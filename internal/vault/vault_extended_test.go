package vault

import (
	"strings"
	"testing"
)

const testKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestNewValidation(t *testing.T) {
	if _, err := New("not-hex"); err == nil {
		t.Fatal("non-hex master key must be rejected")
	}
	if _, err := New("abcd"); err == nil {
		t.Fatal("short master key must be rejected")
	}
	if _, err := New(testKey); err != nil {
		t.Fatalf("valid key must be accepted: %v", err)
	}
	// Empty key: ephemeral dev key with a warning — never silent.
	v, err := New("")
	if err == nil || !strings.Contains(err.Error(), "ephemeral") {
		t.Fatalf("empty key must warn about ephemeral dev key, got %v", err)
	}
	if v == nil || v.KeyID() == "" {
		t.Fatal("ephemeral vault must still be usable")
	}
}

func TestRoundTripManyTenants(t *testing.T) {
	v, _ := New(testKey)
	for _, tc := range []struct{ tenant, secret string }{
		{"tnt-a", "refresh-a"},
		{"tnt-b", "refresh-b"},
		{"tnt-a", "second-secret-same-tenant"},
		{"", "empty-tenant-secret"},
		{"tnt-a", ""}, // empty plaintext round-trips
	} {
		enc, err := v.EncryptRefresh(tc.tenant, tc.secret)
		if err != nil {
			t.Fatalf("encrypt %v: %v", tc, err)
		}
		dec, err := v.DecryptRefresh(tc.tenant, enc)
		if err != nil || dec != tc.secret {
			t.Fatalf("round trip %v: got %q err %v", tc, dec, err)
		}
	}
}

func TestCiphertextIsNonDeterministic(t *testing.T) {
	v, _ := New(testKey)
	a, _ := v.EncryptRefresh("tnt", "same-secret")
	b, _ := v.EncryptRefresh("tnt", "same-secret")
	if a == b {
		t.Fatal("two encryptions of the same secret must differ (random nonce)")
	}
}

func TestTamperedCiphertextFails(t *testing.T) {
	v, _ := New(testKey)
	enc, _ := v.EncryptRefresh("tnt", "refresh-secret-123")
	// Flip a character in the middle of the base64 ciphertext.
	runes := []rune(enc)
	mid := len(runes) / 2
	if runes[mid] == 'A' {
		runes[mid] = 'B'
	} else {
		runes[mid] = 'A'
	}
	if _, err := v.DecryptRefresh("tnt", string(runes)); err == nil {
		t.Fatal("tampered ciphertext must fail authentication (AES-GCM)")
	}
	// Truncated ciphertext.
	if _, err := v.DecryptRefresh("tnt", enc[:10]); err == nil {
		t.Fatal("truncated ciphertext must fail")
	}
	// Not base64 at all.
	if _, err := v.DecryptRefresh("tnt", "!!!not-base64!!!"); err == nil {
		t.Fatal("non-base64 ciphertext must fail")
	}
}

func TestWrongMasterKeyFails(t *testing.T) {
	v1, _ := New(testKey)
	enc, _ := v1.EncryptRefresh("tnt", "refresh-secret-123")
	v2, _ := New("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210")
	if _, err := v2.DecryptRefresh("tnt", enc); err == nil {
		t.Fatal("a different master key must not decrypt the ciphertext")
	}
}

// TestKeyRotationNotImplemented documents an honest gap: the v0.1 vault
// holds per-tenant DEKs only in memory and has no Rotate API, so there
// is no supported way to rotate the master key or a DEK without
// re-encrypting every stored secret. The secret-provider layer
// (internal/secrets) implements Rotate at the secret level; master-key
// rotation is a v0.2 item (see docs/enterprise-readiness.md).
// This test pins the current behaviour so a future rotation
// implementation must update it, rather than silently claiming it.
func TestKeyRotationNotImplemented(t *testing.T) {
	v1, _ := New(testKey)
	enc, err := v1.EncryptRefresh("tnt", "refresh-secret-123")
	if err != nil {
		t.Fatal(err)
	}
	// A fresh vault with a new master key cannot read old ciphertexts:
	// rotation would require re-encryption, which v0.1 does not do.
	v2, _ := New("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	if _, err := v2.DecryptRefresh("tnt", enc); err == nil {
		t.Fatal("new master key must not decrypt old ciphertexts — rotation is not implemented")
	}
	t.Log("master-key rotation is NOT implemented in v0.1 (see docs/enterprise-readiness.md); secret-level rotation is implemented in internal/secrets")
}
