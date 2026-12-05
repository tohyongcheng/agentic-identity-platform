package vault

import "testing"

func TestRoundTrip(t *testing.T) {
	v, err := New("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	enc, err := v.EncryptRefresh("tnt", "refresh-secret-123")
	if err != nil {
		t.Fatal(err)
	}
	if enc == "refresh-secret-123" {
		t.Fatal("ciphertext must not equal plaintext")
	}
	dec, err := v.DecryptRefresh("tnt", enc)
	if err != nil || dec != "refresh-secret-123" {
		t.Fatalf("round trip failed: %q %v", dec, err)
	}
	// Wrong tenant DEK must fail.
	if _, err := v.DecryptRefresh("other-tenant", enc); err == nil {
		t.Fatal("cross-tenant decrypt must fail")
	}
}
