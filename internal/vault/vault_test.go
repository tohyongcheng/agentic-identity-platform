package vault

import (
	"strings"
	"testing"
)

const testMaster = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestRoundTrip(t *testing.T) {
	v, err := New(testMaster)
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
	if !strings.HasPrefix(enc, "aipv2:") {
		t.Fatalf("ciphertext must carry the v0.4e format prefix, got %q", enc[:8])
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

// Per-team DEKs are cryptographically separate: a value sealed under
// team A's DEK must not open under team B's DEK, even in the same tenant.
func TestTeamIsolation(t *testing.T) {
	v, err := New(testMaster)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := v.EncryptRefreshFor("tnt", "team-a", "team-a-secret")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := v.DecryptRefreshFor("tnt", []string{"team-a"}, enc); err != nil || got != "team-a-secret" {
		t.Fatalf("same-team decrypt failed: %q %v", got, err)
	}
	if _, err := v.DecryptRefreshFor("tnt", []string{"team-b"}, enc); err == nil {
		t.Fatal("cross-team decrypt must fail")
	}
	// Tenant-level (no team) must not open a team-sealed value either.
	if _, err := v.DecryptRefresh("tnt", enc); err == nil {
		t.Fatal("tenant-level decrypt of a team-sealed value must fail")
	}
	// And a tenant-level value must not open under a team key.
	enc2, err := v.EncryptRefresh("tnt", "tenant-secret")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.DecryptRefreshFor("tnt", []string{"team-a"}, enc2); err == nil {
		t.Fatal("team decrypt of a tenant-level value must fail")
	}
}

// Rotation without restart: old ciphertexts stay decryptable (old
// DEK version retained), new values seal under the new version.
func TestRotateTeamDEK(t *testing.T) {
	v, err := New(testMaster)
	if err != nil {
		t.Fatal(err)
	}
	old, err := v.EncryptRefreshFor("tnt", "team-a", "before-rotation")
	if err != nil {
		t.Fatal(err)
	}
	ver, err := v.RotateTeamDEK("tnt", "team-a")
	if err != nil || ver != 2 {
		t.Fatalf("rotate must create version 2, got %d %v", ver, err)
	}
	if got, err := v.DecryptRefreshFor("tnt", []string{"team-a"}, old); err != nil || got != "before-rotation" {
		t.Fatalf("pre-rotation ciphertext must still decrypt: %q %v", got, err)
	}
	after, err := v.EncryptRefreshFor("tnt", "team-a", "after-rotation")
	if err != nil {
		t.Fatal(err)
	}
	if after == old {
		t.Fatal("post-rotation ciphertext must differ (new DEK version)")
	}
	if got, err := v.DecryptRefreshFor("tnt", []string{"team-a"}, after); err != nil || got != "after-rotation" {
		t.Fatalf("post-rotation round trip failed: %q %v", got, err)
	}
	if vers := v.DEKVersions("tnt", "team-a"); len(vers) != 2 || vers[0] != 1 || vers[1] != 2 {
		t.Fatalf("expected DEK versions [1 2], got %v", vers)
	}
}

// Master-key rotation re-wraps every DEK under the new master; all
// existing ciphertexts keep decrypting, with no restart.
func TestRotateMasterKey(t *testing.T) {
	v, err := New(testMaster)
	if err != nil {
		t.Fatal(err)
	}
	encA, _ := v.EncryptRefreshFor("tnt", "team-a", "a-secret")
	encT, _ := v.EncryptRefresh("tnt", "tenant-secret")
	if err := v.RotateMasterKey("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"); err != nil {
		t.Fatal(err)
	}
	if got, err := v.DecryptRefreshFor("tnt", []string{"team-a"}, encA); err != nil || got != "a-secret" {
		t.Fatalf("team value must survive master rotation: %q %v", got, err)
	}
	if got, err := v.DecryptRefresh("tnt", encT); err != nil || got != "tenant-secret" {
		t.Fatalf("tenant value must survive master rotation: %q %v", got, err)
	}
	// New values seal under the new master.
	enc, err := v.EncryptRefresh("tnt", "after-master-rotation")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := v.DecryptRefresh("tnt", enc); err != nil || got != "after-master-rotation" {
		t.Fatalf("post-master-rotation round trip failed: %q %v", got, err)
	}
	if err := v.RotateMasterKey("short"); err == nil {
		t.Fatal("malformed new master key must be rejected")
	}
}

// Shredding is crypto-shredding: after the DEKs are deleted, every
// ciphertext sealed under them is permanently undecryptable.
func TestShredTeamAndTenantKeys(t *testing.T) {
	v, err := New(testMaster)
	if err != nil {
		t.Fatal(err)
	}
	encA, _ := v.EncryptRefreshFor("tnt", "team-a", "a-secret")
	encB, _ := v.EncryptRefreshFor("tnt", "team-b", "b-secret")
	encT, _ := v.EncryptRefresh("tnt", "tenant-secret")
	if n := v.ShredTeamKeys("tnt", "team-a"); n == 0 {
		t.Fatal("shred must report destroyed DEK versions")
	}
	if _, err := v.DecryptRefreshFor("tnt", []string{"team-a"}, encA); err == nil {
		t.Fatal("shredded team value must not decrypt")
	}
	// Other teams and the tenant-level key are untouched.
	if got, err := v.DecryptRefreshFor("tnt", []string{"team-b"}, encB); err != nil || got != "b-secret" {
		t.Fatalf("other team's value must survive: %q %v", got, err)
	}
	if got, err := v.DecryptRefresh("tnt", encT); err != nil || got != "tenant-secret" {
		t.Fatalf("tenant value must survive team shred: %q %v", got, err)
	}
	if n := v.ShredTenantKeys("tnt"); n == 0 {
		t.Fatal("tenant shred must report destroyed DEK versions")
	}
	if _, err := v.DecryptRefreshFor("tnt", []string{"team-b"}, encB); err == nil {
		t.Fatal("shredded tenant value must not decrypt")
	}
}

// Pre-v0.4e ciphertexts (bare base64, no format prefix) are rejected.
func TestLegacyCiphertextRejected(t *testing.T) {
	v, err := New(testMaster)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.DecryptRefresh("tnt", "aGVsbG8gd29ybGQ="); err == nil {
		t.Fatal("legacy-format ciphertext must be rejected")
	}
}
