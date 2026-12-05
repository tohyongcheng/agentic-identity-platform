package store

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestGrantLive(t *testing.T) {
	now := time.Now()
	if !(&Grant{ExpiresAt: now.Add(time.Hour)}).Live(now) {
		t.Fatal("unrevoked, unexpired grant must be live")
	}
	if (&Grant{Revoked: true, ExpiresAt: now.Add(time.Hour)}).Live(now) {
		t.Fatal("revoked grant must not be live")
	}
	if (&Grant{ExpiresAt: now.Add(-time.Hour)}).Live(now) {
		t.Fatal("expired grant must not be live")
	}
}

func TestAuditListTenantIsolation(t *testing.T) {
	db := New("")
	db.AuditAppend(&AuditEvent{ID: "1", TenantID: "tnt-a", Action: "exchange", Decision: "allow"})
	db.AuditAppend(&AuditEvent{ID: "2", TenantID: "tnt-b", Action: "exchange", Decision: "allow"})
	db.AuditAppend(&AuditEvent{ID: "3", TenantID: "tnt-a", Action: "revoke", Decision: "allow"})
	got := db.AuditList("tnt-a", 10)
	if len(got) != 2 {
		t.Fatalf("tenant-a audit must have 2 events, got %d", len(got))
	}
	for _, e := range got {
		if e.TenantID != "tnt-a" {
			t.Fatalf("audit list leaked another tenant's event: %+v", e)
		}
	}
	// Newest first.
	if got[0].ID != "3" {
		t.Fatalf("audit must be newest first, got %s", got[0].ID)
	}
	// Limit respected.
	if len(db.AuditList("tnt-a", 1)) != 1 {
		t.Fatal("audit limit must be respected")
	}
	// Empty tenant lists everything (admin view).
	if len(db.AuditList("", 10)) != 3 {
		t.Fatal("empty tenant filter must list all events")
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	db := New(path)
	db.Tenants["t"] = &Tenant{ID: "t", Name: "Acme"}
	db.Users["u"] = &User{ID: "u", TenantID: "t", Email: "a@example.com", Role: RoleUser}
	db.Grants["g"] = &Grant{ID: "g", TenantID: "t", UserID: "u", AgentID: "a", ExpiresAt: time.Now().Add(time.Hour)}
	if err := db.Save(); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("state file must be 0600, got %o", st.Mode().Perm())
	}
	db2 := New(path)
	if err := db2.Load(); err != nil {
		t.Fatal(err)
	}
	if db2.Tenants["t"] == nil || db2.Users["u"] == nil || db2.Grants["g"] == nil {
		t.Fatal("load must restore tenants, users and grants")
	}
	// Leases are in-memory only and must NOT be persisted.
	db.Leases["l"] = &Lease{ID: "l", Value: "secret-value"}
	if err := db.Save(); err != nil {
		t.Fatal(err)
	}
	db3 := New(path)
	_ = db3.Load()
	if _, ok := db3.Leases["l"]; ok {
		t.Fatal("leases must never be persisted to disk")
	}
}

func TestLoadCorruptFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	_ = os.WriteFile(path, []byte("{not json"), 0o600)
	db := New(path)
	if err := db.Load(); err == nil {
		t.Fatal("corrupt state file must error, not silently start empty")
	}
}

func TestLoadMissingFileIsOK(t *testing.T) {
	db := New(filepath.Join(t.TempDir(), "nope.json"))
	if err := db.Load(); err != nil {
		t.Fatalf("missing state file must be OK on first run: %v", err)
	}
}

func TestRolesAreDistinct(t *testing.T) {
	roles := []Role{RoleTenantAdmin, RoleSecOps, RoleTeamAdmin, RoleAgentOwner, RoleUser, RoleAuditor}
	seen := map[Role]bool{}
	for _, r := range roles {
		if r == "" || seen[r] {
			t.Fatalf("roles must be distinct non-empty strings, bad: %q", r)
		}
		seen[r] = true
	}
}
