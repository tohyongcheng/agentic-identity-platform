package broker

import (
	"errors"
	"strings"
	"testing"

	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
)

// fakeRevoker records provider revocations for tests.
type fakeRevoker struct {
	calls []string
	err   error
}

func (f *fakeRevoker) Revoke(refreshToken string) error {
	f.calls = append(f.calls, refreshToken)
	return f.err
}

// TestRevokeCallsProvider: revoking a grant also revokes its refresh
// token at the upstream provider (best-effort, audited).
func TestRevokeCallsProvider(t *testing.T) {
	b, db, _ := fixture(t)
	enc, _ := b.Vault.EncryptRefresh("tnt", "gh-refresh-1")
	if err := db.PutConnection(&store.Connection{ID: "con-gh", TenantID: "tnt", UserID: "usr", Provider: "github", EncryptedRefresh: enc}); err != nil {
		t.Fatal(err)
	}
	rev := &fakeRevoker{}
	b.Revokers = map[string]TokenRevoker{"github": rev}
	if _, err := b.Revoke("grant", "grt", "compromised"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if len(rev.calls) != 1 || rev.calls[0] != "gh-refresh-1" {
		t.Fatalf("provider revoke calls: %v", rev.calls)
	}
	found := false
	for _, e := range db.AuditList("tnt", 100) {
		if e.Action == "provider_revoke" && e.Decision == "allow" {
			found = true
		}
	}
	if !found {
		t.Fatal("no provider_revoke allow audit event")
	}
	// A second revoke of the same (already revoked) grant does not
	// call the provider again — only grants whose state changed
	// here are revoked upstream.
	if _, err := b.Revoke("grant", "grt", "again"); err != nil {
		t.Fatalf("second revoke: %v", err)
	}
	if len(rev.calls) != 1 {
		t.Fatalf("provider revoke called again for an already-revoked grant: %v", rev.calls)
	}
}

// TestRevokeProviderFailureStillRevokesLocally: a provider error is
// audited, never returned — the local revoke already happened.
func TestRevokeProviderFailureStillRevokesLocally(t *testing.T) {
	b, db, _ := fixture(t)
	enc, _ := b.Vault.EncryptRefresh("tnt", "gh-refresh-1")
	if err := db.PutConnection(&store.Connection{ID: "con-gh", TenantID: "tnt", UserID: "usr", Provider: "github", EncryptedRefresh: enc}); err != nil {
		t.Fatal(err)
	}
	b.Revokers = map[string]TokenRevoker{"github": &fakeRevoker{err: errors.New("provider down")}}
	if _, err := b.Revoke("grant", "grt", "compromised"); err != nil {
		t.Fatalf("revoke must succeed despite provider failure: %v", err)
	}
	if g, _ := db.Grant("grt"); !g.Revoked {
		t.Fatal("grant should be revoked locally")
	}
	found := false
	for _, e := range db.AuditList("tnt", 100) {
		if e.Action == "provider_revoke" && e.Decision == "deny" && strings.Contains(e.Detail, "provider down") {
			found = true
		}
	}
	if !found {
		t.Fatal("no provider_revoke deny audit event")
	}
}

// TestRevokeWithoutRevokerIsLocalOnly: no revoker configured means
// the revoke stays local-only and still succeeds.
func TestRevokeWithoutRevokerIsLocalOnly(t *testing.T) {
	b, db, _ := fixture(t)
	if _, err := b.Revoke("grant", "grt", "test"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	for _, e := range db.AuditList("tnt", 100) {
		if e.Action == "provider_revoke" {
			t.Fatalf("unexpected provider_revoke audit without a revoker: %+v", e)
		}
	}
}
