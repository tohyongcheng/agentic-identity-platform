package chain

import (
	"testing"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
)

func seed(t *testing.T) (*store.DB, *store.Tenant, *store.Grant) {
	t.Helper()
	db := store.New("")
	tnt := &store.Tenant{ID: "tnt", Name: "Acme"}
	if err := db.PutTenant(tnt); err != nil {
		t.Fatal(err)
	}
	mkAgent := func(id string, team string) {
		if err := db.PutAgent(&store.Agent{ID: id, TenantID: "tnt", TeamID: team, Name: id, SPIFFEID: "spiffe://acme.example/agents/" + id}); err != nil {
			t.Fatal(err)
		}
	}
	mkGrant := func(id, agentID string, perms []string) *store.Grant {
		g := &store.Grant{ID: id, TenantID: "tnt", UserID: "u1", AgentID: agentID, PermissionSet: "ps", Permissions: perms, Services: []string{"api.github.com"}, ExpiresAt: time.Now().Add(time.Hour)}
		if err := db.PutGrant(g); err != nil {
			t.Fatal(err)
		}
		return g
	}
	mkAgent("root", "team-a")
	mkAgent("child", "team-a")
	mkAgent("leaf", "team-a")
	mkAgent("stranger", "team-b")
	mkGrant("grt-root", "root", []string{"read", "write", "send"})
	mkGrant("grt-child", "child", []string{"read", "write"})
	mkGrant("grt-leaf", "leaf", []string{"read"})
	// stranger has no grant for u1.
	return db, tnt, mkGrant("grt-leaf2", "leaf", []string{"read"})
}

func TestDirectCall(t *testing.T) {
	db, tnt, root := seed(t)
	vc, err := Verify(db, tnt, root, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if vc.Depth != 1 || len(vc.EffectivePermissions) != 1 || vc.EffectivePermissions[0] != "read" {
		t.Fatalf("direct call: %+v", vc)
	}
}

func TestChainIntersection(t *testing.T) {
	db, tnt, _ := seed(t)
	root := &store.Grant{ID: "grt-leaf", TenantID: "tnt", UserID: "u1", AgentID: "leaf", PermissionSet: "ps", Permissions: []string{"read"}, Services: []string{"api.github.com"}, ExpiresAt: time.Now().Add(time.Hour)}
	vc, err := Verify(db, tnt, root, []string{"root", "child", "leaf"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	// root {read,write,send} ∩ child {read,write} ∩ leaf {read} = {read}.
	if len(vc.EffectivePermissions) != 1 || vc.EffectivePermissions[0] != "read" {
		t.Fatalf("intersection wrong: %v", vc.EffectivePermissions)
	}
	if vc.Depth != 3 {
		t.Fatalf("depth = %d", vc.Depth)
	}
}

func TestEmptyScopeHopDoesNotNarrow(t *testing.T) {
	db, tnt, _ := seed(t)
	// The child hop's live grants list no scopes: it imposes no
	// narrowing, so the chain keeps the root/leaf intersection.
	for _, g := range db.GrantsByAgent("child") {
		g.Permissions = nil
		_ = db.PutGrant(g)
	}
	root := &store.Grant{ID: "grt-leaf", TenantID: "tnt", UserID: "u1", AgentID: "leaf", PermissionSet: "ps", Permissions: []string{"read"}, Services: []string{"api.github.com"}, ExpiresAt: time.Now().Add(time.Hour)}
	vc, err := Verify(db, tnt, root, []string{"root", "child", "leaf"}, time.Now())
	if err != nil {
		t.Fatalf("empty-scope hop must not narrow: %v", err)
	}
	if len(vc.EffectivePermissions) != 1 || vc.EffectivePermissions[0] != "read" {
		t.Fatalf("effective must be [read], got %v", vc.EffectivePermissions)
	}
}

func TestChainEmptyIntersectionDenied(t *testing.T) {
	db, tnt, _ := seed(t)
	// Give leaf a grant with a disjoint permission by replacing its grants.
	for _, g := range db.GrantsByAgent("leaf") {
		g.Permissions = []string{"admin"}
		_ = db.PutGrant(g)
	}
	root := &store.Grant{ID: "grt-leaf", TenantID: "tnt", UserID: "u1", AgentID: "leaf", PermissionSet: "ps", Permissions: []string{"admin"}, Services: []string{"api.github.com"}, ExpiresAt: time.Now().Add(time.Hour)}
	if _, err := Verify(db, tnt, root, []string{"root", "leaf"}, time.Now()); err == nil {
		t.Fatal("disjoint chain must be denied")
	}
}

func TestDepthLimitDefaultAndConfigured(t *testing.T) {
	db, tnt, _ := seed(t)
	root := &store.Grant{ID: "grt-leaf", TenantID: "tnt", UserID: "u1", AgentID: "leaf", PermissionSet: "ps", Permissions: []string{"read"}, Services: []string{"api.github.com"}, ExpiresAt: time.Now().Add(time.Hour)}
	// Default max is 3: a 4-hop chain is denied.
	if _, err := Verify(db, tnt, root, []string{"root", "child", "root2", "leaf"}, time.Now()); err == nil {
		t.Fatal("4-hop chain must exceed default depth 3")
	}
	// Tenant configures depth 2: even a 3-hop chain is denied.
	tnt.MaxDelegationDepth = 2
	if _, err := Verify(db, tnt, root, []string{"root", "child", "leaf"}, time.Now()); err == nil {
		t.Fatal("3-hop chain must exceed configured depth 2")
	}
	// ... but a 2-hop chain is allowed.
	if _, err := Verify(db, tnt, root, []string{"child", "leaf"}, time.Now()); err != nil {
		t.Fatalf("2-hop chain within depth 2 must pass: %v", err)
	}
	// Depth above the cap is clamped to 10.
	tnt.MaxDelegationDepth = 99
	if MaxDepthFor(tnt) != MaxDepthLimit {
		t.Fatalf("depth must clamp to %d, got %d", MaxDepthLimit, MaxDepthFor(tnt))
	}
	if MaxDepthFor(nil) != DefaultMaxDepth {
		t.Fatal("nil tenant must get default depth")
	}
}

func TestForgedChainDenied(t *testing.T) {
	db, tnt, _ := seed(t)
	root := &store.Grant{ID: "grt-leaf", TenantID: "tnt", UserID: "u1", AgentID: "leaf", PermissionSet: "ps", Permissions: []string{"read"}, Services: []string{"api.github.com"}, ExpiresAt: time.Now().Add(time.Hour)}
	cases := map[string][]string{
		"hop with no live grant":  {"stranger", "leaf"},
		"leaf is not grant agent": {"root", "child"},
		"unknown agent":           {"root", "ghost", "leaf"},
		"repeated agent (cycle)":  {"root", "child", "child", "leaf"},
	}
	for name, ch := range cases {
		if _, err := Verify(db, tnt, root, ch, time.Now()); err == nil {
			t.Fatalf("%s: forged chain must be denied", name)
		}
	}
}

func TestSuspendedHopDenied(t *testing.T) {
	db, tnt, _ := seed(t)
	a, _ := db.Agent("child")
	a.Suspended = true
	_ = db.PutAgent(a)
	root := &store.Grant{ID: "grt-leaf", TenantID: "tnt", UserID: "u1", AgentID: "leaf", PermissionSet: "ps", Permissions: []string{"read"}, Services: []string{"api.github.com"}, ExpiresAt: time.Now().Add(time.Hour)}
	if _, err := Verify(db, tnt, root, []string{"root", "child", "leaf"}, time.Now()); err == nil {
		t.Fatal("suspended hop must be denied")
	}
}

func TestRevokedHopGrantDenied(t *testing.T) {
	db, tnt, _ := seed(t)
	for _, g := range db.GrantsByAgent("child") {
		g.Revoked = true
		_ = db.PutGrant(g)
	}
	root := &store.Grant{ID: "grt-leaf", TenantID: "tnt", UserID: "u1", AgentID: "leaf", PermissionSet: "ps", Permissions: []string{"read"}, Services: []string{"api.github.com"}, ExpiresAt: time.Now().Add(time.Hour)}
	if _, err := Verify(db, tnt, root, []string{"root", "child", "leaf"}, time.Now()); err == nil {
		t.Fatal("revoked hop grant must be denied")
	}
}
