package api

import (
	"strings"
	"testing"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
)

// TestKeysRotateAndShred exercises the v0.4e key endpoints end to end
// against the real server: team-DEK rotation keeps old ciphertexts
// decryptable, master rotation re-wraps, and shredding makes a
// team's refresh token permanently undecryptable.
func TestKeysRotateAndShred(t *testing.T) {
	_, db, client, base := e2eServer(t)
	// Dedicated team-a user/agent/grant so the exchange below really
	// depends on a refresh token sealed under team-a's DEK.
	now := time.Now()
	db.Users["usr-team"] = &store.User{ID: "usr-team", TenantID: "tnt", TeamID: "team-a", Email: "team@acme.example", Role: store.RoleUser}
	db.Agents["agt-team"] = &store.Agent{ID: "agt-team", TenantID: "tnt", TeamID: "team-a", Name: "team-agent", SPIFFEID: "spiffe://acme.example/agents/team-agent"}
	db.Grants["grt-team"] = &store.Grant{ID: "grt-team", TenantID: "tnt", UserID: "usr-team", AgentID: "agt-team",
		PermissionSet: "Read", Permissions: []string{"repo:read"}, Services: []string{"127.0.0.1"}, ExpiresAt: now.Add(time.Hour)}
	db.Sessions["ses-team"] = &store.Session{ID: "ses-team", AgentID: "agt-team", TenantID: "tnt", UserID: "usr-team", ExpiresAt: now.Add(time.Hour)}
	exchange := func() int {
		code, _ := e2ePost(t, client, base+"/v1/exchange", map[string]any{
			"grant_id": "grt-team", "audience": "127.0.0.1", "tool": "http.fetch", "session_id": "ses-team"})
		return code
	}
	exchangeWithBody := func() (int, string) {
		return e2ePost(t, client, base+"/v1/exchange", map[string]any{
			"grant_id": "grt-team", "audience": "127.0.0.1", "tool": "http.fetch", "session_id": "ses-team"})
	}
	// Log in as the team user and store a refresh token: sealed
	// under team-a's DEK (v0.4e team-scoped encryption).
	if code, _ := e2ePost(t, client, base+"/auth/dev-login", map[string]any{"email": "team@acme.example"}); code != 200 {
		t.Fatalf("login as team user: %d", code)
	}
	code, body := e2ePost(t, client, base+"/v1/connections", map[string]any{
		"provider": "demo", "refresh_token": "demo-refresh-team", "scopes": []string{"repo:read"}})
	if code != 201 {
		t.Fatalf("create connection: %d %s", code, body)
	}
	if code := exchange(); code != 200 {
		t.Fatalf("exchange before rotation: %d", code)
	}
	// Rotate the team DEK as admin: new version, old ciphertext
	// still decrypts (old DEK version retained).
	if code, _ := e2ePost(t, client, base+"/auth/dev-login", map[string]any{"email": "admin@acme.example"}); code != 200 {
		t.Fatalf("login as admin: %d", code)
	}
	code, body = e2ePost(t, client, base+"/v1/keys/rotate", map[string]any{
		"tenant_id": "tnt", "team_id": "team-a", "kind": "team-dek"})
	if code != 200 || !strings.Contains(body, `"version":2`) {
		t.Fatalf("rotate team DEK: %d %s", code, body)
	}
	if code, _ := e2ePost(t, client, base+"/auth/dev-login", map[string]any{"email": "team@acme.example"}); code != 200 {
		t.Fatalf("login as team user: %d", code)
	}
	if code := exchange(); code != 200 {
		t.Fatalf("exchange after team-DEK rotation: %d", code)
	}
	// Rotate the master key: everything still decrypts.
	if code, _ := e2ePost(t, client, base+"/auth/dev-login", map[string]any{"email": "admin@acme.example"}); code != 200 {
		t.Fatalf("login as admin: %d", code)
	}
	code, body = e2ePost(t, client, base+"/v1/keys/rotate", map[string]any{
		"tenant_id": "tnt", "kind": "master",
		"new_master_key": "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"})
	if code != 200 || !strings.Contains(body, "local-kms-v2") {
		t.Fatalf("rotate master: %d %s", code, body)
	}
	if code, _ := e2ePost(t, client, base+"/auth/dev-login", map[string]any{"email": "team@acme.example"}); code != 200 {
		t.Fatalf("login as team user: %d", code)
	}
	if code := exchange(); code != 200 {
		t.Fatalf("exchange after master rotation: %d", code)
	}
	// A user (non-admin) may not rotate keys.
	if code, _ := e2ePost(t, client, base+"/v1/keys/rotate", map[string]any{
		"tenant_id": "tnt", "team_id": "team-a", "kind": "team-dek"}); code != 403 {
		t.Fatalf("user rotating keys must be 403, got %d", code)
	}
	// Shred team-a's keys as admin: the connection's refresh token
	// can no longer be decrypted, so exchange fails.
	if code, _ := e2ePost(t, client, base+"/auth/dev-login", map[string]any{"email": "admin@acme.example"}); code != 200 {
		t.Fatalf("login as admin: %d", code)
	}
	code, body = e2ePost(t, client, base+"/v1/keys/shred", map[string]any{
		"tenant_id": "tnt", "team_id": "team-a", "scope": "team"})
	if code != 200 {
		t.Fatalf("shred team: %d %s", code, body)
	}
	if code, _ := e2ePost(t, client, base+"/auth/dev-login", map[string]any{"email": "team@acme.example"}); code != 200 {
		t.Fatalf("login as team user: %d", code)
	}
	if code, body := exchangeWithBody(); code != 403 || !strings.Contains(body, "vault decrypt failed") {
		t.Fatalf("exchange after shred must be denied (vault decrypt failed), got %d %s", code, body)
	}
	_ = db
}

// TestTenantDepthUpdate checks the per-tenant delegation depth
// setting: create with a depth, update it, clamp out-of-range
// values, and refuse non-admins.
func TestTenantDepthUpdate(t *testing.T) {
	_, _, client, base := e2eServer(t)
	if code, _ := e2ePost(t, client, base+"/auth/dev-login", map[string]any{"email": "admin@acme.example"}); code != 200 {
		t.Fatalf("login: %d", code)
	}
	code, body := e2ePost(t, client, base+"/v1/tenants", map[string]any{
		"name": "Depth Co", "slug": "depth", "max_delegation_depth": 5})
	if code != 201 || !strings.Contains(body, `"max_delegation_depth":5`) {
		t.Fatalf("create tenant with depth: %d %s", code, body)
	}
	// Update the seeded tenant's depth (admin's own tenant).
	code, body = e2ePut(t, client, base+"/v1/tenants/tnt", map[string]any{"max_delegation_depth": 2})
	if code != 200 || !strings.Contains(body, `"max_delegation_depth":2`) {
		t.Fatalf("update depth: %d %s", code, body)
	}
	// Out-of-range clamps to the 1..10 cap.
	code, body = e2ePut(t, client, base+"/v1/tenants/tnt", map[string]any{"max_delegation_depth": 99})
	if code != 200 || !strings.Contains(body, `"max_delegation_depth":10`) {
		t.Fatalf("depth must clamp to 10: %d %s", code, body)
	}
	// A plain user may not update a tenant.
	if code, _ := e2ePost(t, client, base+"/auth/dev-login", map[string]any{"email": "user1@acme.example"}); code != 200 {
		t.Fatalf("login as user: %d", code)
	}
	if code, _ := e2ePut(t, client, base+"/v1/tenants/tnt", map[string]any{"max_delegation_depth": 3}); code != 403 {
		t.Fatalf("user updating tenant must be 403, got %d", code)
	}
}
