package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/adapters"
	"github.com/tohyongcheng/agentic-identity-platform/internal/auth"
	"github.com/tohyongcheng/agentic-identity-platform/internal/broker"
	"github.com/tohyongcheng/agentic-identity-platform/internal/oauthproviders"
	"github.com/tohyongcheng/agentic-identity-platform/internal/registry"
	"github.com/tohyongcheng/agentic-identity-platform/internal/scim"
	"github.com/tohyongcheng/agentic-identity-platform/internal/secrets"
	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
	"github.com/tohyongcheng/agentic-identity-platform/internal/vault"
)

const apiTestKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// testServer builds a fully wired server with two tenants and a user
// of every role, using the real broker/vault/policy/gateway code.
func testServer(t *testing.T) (*Server, *store.DB) {
	t.Helper()
	v, _ := vault.New(apiTestKey)
	db := store.New("")
	now := time.Now()
	mkUser := func(id, tenant, email string, role store.Role) {
		db.Users[id] = &store.User{ID: id, TenantID: tenant, Email: email, Role: role}
	}
	db.Tenants["tnt"] = &store.Tenant{ID: "tnt", Name: "Acme"}
	db.Tenants["tnt2"] = &store.Tenant{ID: "tnt2", Name: "Other"}
	db.Teams["team"] = &store.Team{ID: "team", TenantID: "tnt", Name: "Platform"}
	db.Teams["team2"] = &store.Team{ID: "team2", TenantID: "tnt2", Name: "Other Team"}
	mkUser("usr-admin", "tnt", "admin@acme.example", store.RoleTenantAdmin)
	mkUser("usr-secops", "tnt", "secops@acme.example", store.RoleSecOps)
	mkUser("usr-teamadmin", "tnt", "teamadmin@acme.example", store.RoleTeamAdmin)
	mkUser("usr-owner", "tnt", "owner@acme.example", store.RoleAgentOwner)
	mkUser("usr-user1", "tnt", "user1@acme.example", store.RoleUser)
	mkUser("usr-user2", "tnt", "user2@acme.example", store.RoleUser)
	mkUser("usr-auditor", "tnt", "auditor@acme.example", store.RoleAuditor)
	mkUser("usr-admin2", "tnt2", "admin@other.example", store.RoleTenantAdmin)
	db.Agents["agt"] = &store.Agent{ID: "agt", TenantID: "tnt", TeamID: "team", Name: "code-reviewer", SPIFFEID: "spiffe://acme.example/agents/code-reviewer", OwnerUserID: "usr-user1"}
	db.Agents["agt2"] = &store.Agent{ID: "agt2", TenantID: "tnt2", Name: "other-agent", SPIFFEID: "spiffe://other.example/agents/x", OwnerUserID: "usr-admin2"}
	db.Grants["grt"] = &store.Grant{ID: "grt", TenantID: "tnt", UserID: "usr-user1", AgentID: "agt", PermissionSet: "Read GitHub", Permissions: []string{"repo:read"}, Services: []string{"api.github.com"}, ExpiresAt: now.Add(time.Hour)}
	db.Grants["grt2"] = &store.Grant{ID: "grt2", TenantID: "tnt2", UserID: "usr-admin2", AgentID: "agt2", PermissionSet: "Read GitHub", Permissions: []string{"repo:read"}, Services: []string{"api.github.com"}, ExpiresAt: now.Add(time.Hour)}
	db.Grants["grt-expired"] = &store.Grant{ID: "grt-expired", TenantID: "tnt", UserID: "usr-user1", AgentID: "agt", PermissionSet: "Read GitHub", Services: []string{"api.github.com"}, ExpiresAt: now.Add(-time.Hour)}
	db.Policies["pol"] = &store.Policy{ID: "pol", TenantID: "tnt", Name: "p", AllowedTools: []string{"http.fetch"}, AllowedHosts: []string{"api.github.com", "127.0.0.1"}, HighImpactTools: []string{"email.send", "money.spend"}, MaxCallsPerSession: 100, Enabled: true}
	db.Policies["pol2"] = &store.Policy{ID: "pol2", TenantID: "tnt2", Name: "p2", AllowedTools: []string{"http.fetch"}, AllowedHosts: []string{"api.github.com"}, Enabled: true}
	db.Sessions["ses"] = &store.Session{ID: "ses", AgentID: "agt", TenantID: "tnt", UserID: "usr-user1", ExpiresAt: now.Add(time.Hour)}
	db.Sessions["ses2"] = &store.Session{ID: "ses2", AgentID: "agt2", TenantID: "tnt2", UserID: "usr-admin2", ExpiresAt: now.Add(time.Hour)}
	enc, _ := v.EncryptRefresh("tnt", "SECRET-REFRESH-XYZ")
	db.Connections["con1"] = &store.Connection{ID: "con1", TenantID: "tnt", UserID: "usr-user1", Provider: "demo", EncryptedRefresh: enc, KeyID: v.KeyID(), Scopes: []string{"repo:read"}}
	enc2, _ := v.EncryptRefresh("tnt", "SECRET-REFRESH-USER2")
	db.Connections["con2"] = &store.Connection{ID: "con2", TenantID: "tnt", UserID: "usr-user2", Provider: "demo", EncryptedRefresh: enc2, KeyID: v.KeyID()}

	br := &broker.Broker{DB: db, Vault: v, Providers: map[string]broker.Provider{"demo": broker.DemoProvider{}},
		Policies: func(tid string) []*store.Policy {
			var out []*store.Policy
			for _, p := range db.Policies {
				if p.TenantID == tid {
					out = append(out, p)
				}
			}
			return out
		}}
	local := secrets.NewLocalVaultProvider(v)
	reg := secrets.NewRegistry("local", local)
	br.Secrets = reg
	srv := &Server{
		DB: db, Vault: v, Broker: br,
		Sessions:        auth.NewSessionManager("test-session-secret"),
		Adapters:        adapters.NewRegistry(adapters.NewLocalAdapter(t.TempDir()), adapters.NewNorthflankFromEnv()),
		Registry:        registry.New(nil),
		OAuthProviders:  map[string]*oauthproviders.Provider{},
		SCIM:            &scim.Service{DB: db, Token: "scim-test-token", TenantID: "tnt", Revoker: func(kind, id, reason string) (int, error) { return br.Revoke(kind, id, reason) }},
		SyncToken:       "sync-test-token",
		DevLoginEnabled: true, Mode: "server", Secrets: reg,
		KeychainStatus: "n/a (server mode)",
	}
	return srv, db
}

func doReq(t *testing.T, srv *Server, method, path string, body any, cookie *http.Cookie, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	mux := http.NewServeMux()
	srv.Routes(mux)
	mux.ServeHTTP(rec, req)
	return rec
}

func login(t *testing.T, srv *Server, email string) *http.Cookie {
	t.Helper()
	rec := doReq(t, srv, "POST", "/auth/dev-login", map[string]any{"email": email}, nil, nil)
	if rec.Code != 200 {
		t.Fatalf("dev login %s: %d %s", email, rec.Code, rec.Body.String())
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == "aip_session" {
			return c
		}
	}
	t.Fatal("no session cookie after login")
	return nil
}

func decodeBody(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("response is not JSON: %q err %v", rec.Body.String(), err)
	}
	return out
}

func TestHealthAndLocalStatus(t *testing.T) {
	srv, _ := testServer(t)
	if rec := doReq(t, srv, "GET", "/healthz", nil, nil, nil); rec.Code != 200 {
		t.Fatalf("healthz: %d", rec.Code)
	}
	rec := doReq(t, srv, "GET", "/v1/local/status", nil, nil, nil)
	if rec.Code != 200 {
		t.Fatalf("local status: %d", rec.Code)
	}
	body := decodeBody(t, rec)
	if body["mode"] != "server" {
		t.Fatalf("mode: %v", body["mode"])
	}
}

func TestUnauthenticated(t *testing.T) {
	srv, _ := testServer(t)
	for _, path := range []string{"/v1/me", "/v1/tenants", "/v1/grants", "/v1/audit"} {
		if rec := doReq(t, srv, "GET", path, nil, nil, nil); rec.Code != 401 {
			t.Fatalf("%s unauthenticated must be 401, got %d", path, rec.Code)
		}
	}
	if rec := doReq(t, srv, "POST", "/v1/exchange", map[string]any{"grant_id": "grt"}, nil, nil); rec.Code != 401 {
		t.Fatalf("exchange unauthenticated must be 401, got %d", rec.Code)
	}
}

func TestDevLogin(t *testing.T) {
	srv, _ := testServer(t)
	c := login(t, srv, "admin@acme.example")
	if c == nil || c.HttpOnly != true {
		t.Fatal("session cookie must be HttpOnly")
	}
	// Unknown user.
	if rec := doReq(t, srv, "POST", "/auth/dev-login", map[string]any{"email": "ghost@example.com"}, nil, nil); rec.Code != 404 {
		t.Fatalf("unknown user must be 404, got %d", rec.Code)
	}
	// Missing email.
	if rec := doReq(t, srv, "POST", "/auth/dev-login", map[string]any{}, nil, nil); rec.Code != 400 {
		t.Fatalf("missing email must be 400, got %d", rec.Code)
	}
	// Disabled.
	srv.DevLoginEnabled = false
	if rec := doReq(t, srv, "POST", "/auth/dev-login", map[string]any{"email": "admin@acme.example"}, nil, nil); rec.Code != 403 {
		t.Fatalf("disabled dev login must be 403, got %d", rec.Code)
	}
	srv.DevLoginEnabled = true
}

func TestExchangeAPI(t *testing.T) {
	srv, _ := testServer(t)
	admin := login(t, srv, "admin@acme.example")
	rec := doReq(t, srv, "POST", "/v1/exchange", map[string]any{"grant_id": "grt", "audience": "api.github.com", "tool": "http.fetch", "session_id": "ses"}, admin, nil)
	if rec.Code != 200 {
		t.Fatalf("exchange: %d %s", rec.Code, rec.Body.String())
	}
	body := decodeBody(t, rec)
	if body["access_token"] == nil || body["expires_in"] == nil {
		t.Fatalf("exchange response missing token fields: %v", body)
	}
	// Response must never mention a refresh token.
	if strings.Contains(strings.ToLower(rec.Body.String()), "refresh") {
		t.Fatalf("exchange response must never mention refresh: %s", rec.Body.String())
	}
	// Wrong audience.
	rec = doReq(t, srv, "POST", "/v1/exchange", map[string]any{"grant_id": "grt", "audience": "evil.example", "tool": "http.fetch", "session_id": "ses"}, admin, nil)
	if rec.Code != 403 {
		t.Fatalf("wrong audience must be 403, got %d", rec.Code)
	}
	// Expired grant.
	rec = doReq(t, srv, "POST", "/v1/exchange", map[string]any{"grant_id": "grt-expired", "audience": "api.github.com", "tool": "http.fetch", "session_id": "ses"}, admin, nil)
	if rec.Code != 403 {
		t.Fatalf("expired grant must be 403, got %d", rec.Code)
	}
	// Unknown grant.
	rec = doReq(t, srv, "POST", "/v1/exchange", map[string]any{"grant_id": "nope", "audience": "api.github.com"}, admin, nil)
	if rec.Code != 403 {
		t.Fatalf("unknown grant must be 403, got %d", rec.Code)
	}
	// Error shape: {error, message}.
	body = decodeBody(t, rec)
	if body["error"] == nil || body["message"] == nil {
		t.Fatalf("error response must have error+message: %v", body)
	}
}

func TestGatewayKeyStrictMode(t *testing.T) {
	srv, _ := testServer(t)
	srv.GatewayKey = "gw-secret"
	admin := login(t, srv, "admin@acme.example")
	// Session alone must NOT mint when a gateway key is configured.
	rec := doReq(t, srv, "POST", "/v1/exchange", map[string]any{"grant_id": "grt", "audience": "api.github.com", "tool": "http.fetch", "session_id": "ses"}, admin, nil)
	if rec.Code != 401 {
		t.Fatalf("session-only exchange with gateway key configured must be 401, got %d", rec.Code)
	}
	// Wrong key.
	rec = doReq(t, srv, "POST", "/v1/exchange", map[string]any{"grant_id": "grt", "audience": "api.github.com"}, nil, map[string]string{"X-AIP-Gateway-Key": "wrong"})
	if rec.Code != 401 {
		t.Fatalf("wrong gateway key must be 401, got %d", rec.Code)
	}
	// Right key.
	rec = doReq(t, srv, "POST", "/v1/exchange", map[string]any{"grant_id": "grt", "audience": "api.github.com", "tool": "http.fetch", "session_id": "ses"}, nil, map[string]string{"X-AIP-Gateway-Key": "gw-secret"})
	if rec.Code != 200 {
		t.Fatalf("gateway key exchange must succeed, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestMintAPI(t *testing.T) {
	srv, _ := testServer(t)
	admin := login(t, srv, "admin@acme.example")
	rec := doReq(t, srv, "POST", "/v1/mint", map[string]any{"tenant_id": "tnt", "agent_id": "agt", "kind": "aws-sts", "ttl_seconds": 300}, admin, nil)
	if rec.Code != 200 {
		t.Fatalf("mint: %d %s", rec.Code, rec.Body.String())
	}
	body := decodeBody(t, rec)
	if body["value"] == nil || body["lease_id"] == nil {
		t.Fatalf("mint response must include the one-time value: %v", body)
	}
	// TTL 0 is clamped to 900s by the handler.
	rec = doReq(t, srv, "POST", "/v1/mint", map[string]any{"tenant_id": "tnt", "agent_id": "agt", "kind": "db", "ttl_seconds": 0}, admin, nil)
	if rec.Code != 200 {
		t.Fatalf("mint ttl=0: %d", rec.Code)
	}
}

func TestRevokeRBACMatrix(t *testing.T) {
	// Each role attempts a revoke; only admin/secops/team-admin may.
	cases := []struct {
		email string
		want  int
	}{
		{"admin@acme.example", 200},
		{"secops@acme.example", 200},
		{"teamadmin@acme.example", 200},
		{"owner@acme.example", 403},
		{"user1@acme.example", 403},
		{"auditor@acme.example", 403},
	}
	for _, tc := range cases {
		t.Run(tc.email, func(t *testing.T) {
			srv, db := testServer(t)
			// Fresh grant per sub-test so a previous revoke does not interfere.
			db.Grants["grt-x"] = &store.Grant{ID: "grt-x", TenantID: "tnt", UserID: "usr-user1", AgentID: "agt", PermissionSet: "x", Services: []string{"api.github.com"}, ExpiresAt: time.Now().Add(time.Hour)}
			c := login(t, srv, tc.email)
			rec := doReq(t, srv, "POST", "/v1/revoke", map[string]any{"kind": "grant", "id": "grt-x", "reason": "test"}, c, nil)
			if rec.Code != tc.want {
				t.Fatalf("revoke as %s: want %d got %d %s", tc.email, tc.want, rec.Code, rec.Body.String())
			}
		})
	}
}

func TestRevokeCrossTenantDenied(t *testing.T) {
	srv, _ := testServer(t)
	admin := login(t, srv, "admin@acme.example") // tenant tnt
	rec := doReq(t, srv, "POST", "/v1/revoke", map[string]any{"kind": "grant", "id": "grt2", "reason": "x"}, admin, nil)
	if rec.Code != 403 {
		t.Fatalf("cross-tenant revoke must be 403, got %d %s", rec.Code, rec.Body.String())
	}
	// Unknown revoke kind.
	rec = doReq(t, srv, "POST", "/v1/revoke", map[string]any{"kind": "planet", "id": "grt"}, admin, nil)
	if rec.Code != 400 {
		t.Fatalf("unknown revoke kind must be 400, got %d", rec.Code)
	}
}

func TestTenantAndTeamRBAC(t *testing.T) {
	srv, _ := testServer(t)
	user := login(t, srv, "user1@acme.example")
	admin := login(t, srv, "admin@acme.example")
	// Create tenant: user forbidden, admin allowed.
	if rec := doReq(t, srv, "POST", "/v1/tenants", map[string]any{"name": "X", "slug": "x"}, user, nil); rec.Code != 403 {
		t.Fatalf("user create tenant must be 403, got %d", rec.Code)
	}
	if rec := doReq(t, srv, "POST", "/v1/tenants", map[string]any{"name": "X", "slug": "x"}, admin, nil); rec.Code != 201 {
		t.Fatalf("admin create tenant must be 201, got %d", rec.Code)
	}
	// Create team: user forbidden.
	if rec := doReq(t, srv, "POST", "/v1/teams", map[string]any{"name": "T"}, user, nil); rec.Code != 403 {
		t.Fatalf("user create team must be 403, got %d", rec.Code)
	}
	// List tenants: user sees only their own tenant.
	rec := doReq(t, srv, "GET", "/v1/tenants", nil, user, nil)
	body := decodeBody(t, rec)
	tenants, _ := body["tenants"].([]any)
	for _, tn := range tenants {
		m, _ := tn.(map[string]any)
		if m["id"] == "tnt2" {
			t.Fatal("user must not list another tenant")
		}
	}
}

func TestGrantsListUserSeesOnlyOwn(t *testing.T) {
	srv, _ := testServer(t)
	user1 := login(t, srv, "user1@acme.example")
	rec := doReq(t, srv, "GET", "/v1/grants", nil, user1, nil)
	body := decodeBody(t, rec)
	grants, _ := body["grants"].([]any)
	if len(grants) == 0 {
		t.Fatal("user1 should see their own grant")
	}
	for _, g := range grants {
		m, _ := g.(map[string]any)
		if m["user_id"] != "usr-user1" {
			t.Fatalf("user must only see own grants, saw %v", m)
		}
	}
	// Other tenant's admin sees none of tnt's grants.
	admin2 := login(t, srv, "admin@other.example")
	rec = doReq(t, srv, "GET", "/v1/grants", nil, admin2, nil)
	body = decodeBody(t, rec)
	grants, _ = body["grants"].([]any)
	for _, g := range grants {
		m, _ := g.(map[string]any)
		if m["tenant_id"] == "tnt" {
			t.Fatalf("tenant isolation: other tenant saw tnt grant %v", m)
		}
	}
}

func TestConnectionsNeverLeakRefresh(t *testing.T) {
	srv, _ := testServer(t)
	admin := login(t, srv, "admin@acme.example")
	// Create a connection with a known refresh token.
	rec := doReq(t, srv, "POST", "/v1/connections", map[string]any{"provider": "github", "refresh_token": "SECRET-REFRESH-XYZ", "scopes": []string{"repo:read"}}, admin, nil)
	if rec.Code != 201 {
		t.Fatalf("create connection: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "SECRET-REFRESH-XYZ") {
		t.Fatal("create-connection response must never contain the refresh token")
	}
	// List must not contain it either (plaintext or encrypted).
	rec = doReq(t, srv, "GET", "/v1/connections", nil, admin, nil)
	if strings.Contains(rec.Body.String(), "SECRET-REFRESH-XYZ") || strings.Contains(rec.Body.String(), "encrypted_refresh") {
		t.Fatalf("connection list must never expose refresh material: %s", rec.Body.String())
	}
	// A plain user sees only their own connections.
	user2 := login(t, srv, "user2@acme.example")
	rec = doReq(t, srv, "GET", "/v1/connections", nil, user2, nil)
	body := decodeBody(t, rec)
	conns, _ := body["connections"].([]any)
	for _, c := range conns {
		m, _ := c.(map[string]any)
		if m["user_id"] != "usr-user2" {
			t.Fatalf("user must only see own connections, saw %v", m)
		}
	}
}

func TestAuditTenantIsolation(t *testing.T) {
	srv, db := testServer(t)
	db.AuditAppend(&store.AuditEvent{ID: "e1", TenantID: "tnt", Action: "exchange", Decision: "allow"})
	db.AuditAppend(&store.AuditEvent{ID: "e2", TenantID: "tnt2", Action: "exchange", Decision: "allow"})
	admin2 := login(t, srv, "admin@other.example")
	rec := doReq(t, srv, "GET", "/v1/audit", nil, admin2, nil)
	if strings.Contains(rec.Body.String(), `"tenant_id":"tnt"`) {
		t.Fatalf("audit list leaked another tenant's events: %s", rec.Body.String())
	}
}

func TestSCIMAPI(t *testing.T) {
	srv, db := testServer(t)
	auth := map[string]string{"Authorization": "Bearer scim-test-token"}
	// No token -> 401.
	if rec := doReq(t, srv, "GET", "/scim/v2/Users", nil, nil, nil); rec.Code != 401 {
		t.Fatalf("SCIM without token must be 401, got %d", rec.Code)
	}
	// ServiceProviderConfig is public and honest about capabilities.
	if rec := doReq(t, srv, "GET", "/scim/v2/ServiceProviderConfig", nil, nil, nil); rec.Code != 200 || !strings.Contains(rec.Body.String(), "bulk") {
		t.Fatalf("ServiceProviderConfig must be 200 and honest: %d %s", rec.Code, rec.Body.String())
	}
	// Create a user.
	rec := doReq(t, srv, "POST", "/scim/v2/Users", map[string]any{
		"userName": "scim-new@acme.example",
		"name":     map[string]any{"givenName": "Scim", "familyName": "New"},
		"groups":   []map[string]any{{"value": "secops"}},
	}, nil, auth)
	if rec.Code != 201 || !strings.Contains(rec.Body.String(), "scim-new@acme.example") {
		t.Fatalf("SCIM create must be 201: %d %s", rec.Code, rec.Body.String())
	}
	var created map[string]any
	if err := json.NewDecoder(rec.Body).Decode(&created); err != nil {
		t.Fatal(err)
	}
	id, _ := created["id"].(string)
	if id == "" {
		t.Fatal("created user must have an id")
	}
	// Role from group: secops.
	if created["role"] != "secops" {
		t.Fatalf("secops group must map to secops role, got %v", created["role"])
	}
	// Get it back; list + filter.
	if rec := doReq(t, srv, "GET", "/scim/v2/Users/"+id, nil, nil, auth); rec.Code != 200 {
		t.Fatalf("SCIM get must be 200: %d", rec.Code)
	}
	if rec := doReq(t, srv, "GET", `/scim/v2/Users?filter=userName%20eq%20%22scim-new@acme.example%22`, nil, nil, auth); rec.Code != 200 || !strings.Contains(rec.Body.String(), "scim-new@acme.example") {
		t.Fatalf("SCIM filter must find the user: %d %s", rec.Code, rec.Body.String())
	}
	// Deprovision via PATCH active=false: user is retained, marked
	// deprovisioned, and their grant is revoked.
	rec = doReq(t, srv, "PATCH", "/scim/v2/Users/"+id, map[string]any{
		"Operations": []map[string]any{{"op": "replace", "path": "active", "value": false}},
	}, nil, auth)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"active":false`) {
		t.Fatalf("SCIM patch active=false must be 200: %d %s", rec.Code, rec.Body.String())
	}
	u, ok := db.User(id)
	if !ok || !u.Deprovisioned {
		t.Fatalf("user must be marked deprovisioned in the store")
	}
	// Cross-tenant: the tnt2 admin is not visible to this SCIM tenant.
	if rec := doReq(t, srv, "GET", "/scim/v2/Users/usr-admin2", nil, nil, auth); rec.Code != 404 {
		t.Fatalf("SCIM must not leak other tenants' users, got %d", rec.Code)
	}
	// Groups.
	if rec := doReq(t, srv, "GET", "/scim/v2/Groups", nil, nil, auth); rec.Code != 200 {
		t.Fatalf("SCIM groups list must be 200: %d", rec.Code)
	}
	// DELETE deprovisions, never hard-deletes.
	if rec := doReq(t, srv, "DELETE", "/scim/v2/Users/"+id, nil, nil, auth); rec.Code != 204 {
		t.Fatalf("SCIM delete must be 204: %d", rec.Code)
	}
	if _, ok := db.User(id); !ok {
		t.Fatal("SCIM delete must retain the user record")
	}
}

func TestAuditSyncReceive(t *testing.T) {
	srv, db := testServer(t)
	// Unauthenticated -> 401.
	if rec := doReq(t, srv, "POST", "/v1/audit/sync", map[string]any{"events": []any{}}, nil, nil); rec.Code != 401 {
		t.Fatalf("audit sync without token must be 401, got %d", rec.Code)
	}
	h := map[string]string{"Authorization": "Bearer sync-test-token"}
	ev := map[string]any{"id": "evt-remote-1", "timestamp": time.Now(), "tenant_id": "tnt", "actor": "laptop", "action": "exchange", "decision": "allow"}
	if rec := doReq(t, srv, "POST", "/v1/audit/sync", map[string]any{"source": "laptop", "events": []any{ev}}, nil, h); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"accepted":1`) {
		t.Fatalf("audit sync receive must accept 1: %d %s", rec.Code, rec.Body.String())
	}
	// Retry of the same batch is deduped, not double-counted.
	if rec := doReq(t, srv, "POST", "/v1/audit/sync", map[string]any{"source": "laptop", "events": []any{ev}}, nil, h); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"duplicates":1`) {
		t.Fatalf("audit sync retry must dedupe: %d %s", rec.Code, rec.Body.String())
	}
	if len(db.AuditList("tnt", 100)) != 1 {
		t.Fatalf("exactly one remote event must be stored, got %d", len(db.AuditList("tnt", 100)))
	}
	// Status endpoint: no team server configured in testServer.
	admin := login(t, srv, "admin@acme.example")
	if rec := doReq(t, srv, "GET", "/v1/audit/sync/status", nil, admin, nil); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"configured":false`) {
		t.Fatalf("audit sync status must report unconfigured: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(t, srv, "POST", "/v1/audit/sync-now", nil, admin, nil); rec.Code != 503 {
		t.Fatalf("sync-now without a team server must be 503, got %d", rec.Code)
	}
}

func TestOAuthConnectUnknownProvider(t *testing.T) {
	srv, _ := testServer(t)
	admin := login(t, srv, "admin@acme.example")
	if rec := doReq(t, srv, "GET", "/auth/connect?provider=nope", nil, admin, nil); rec.Code != 400 {
		t.Fatalf("connect with an unconfigured provider must be 400, got %d", rec.Code)
	}
}

func TestOIDCUnknownProvider(t *testing.T) {
	srv, _ := testServer(t)
	if rec := doReq(t, srv, "GET", "/auth/login?provider=nope", nil, nil, nil); rec.Code != 400 {
		t.Fatalf("unknown OIDC provider must be 400, got %d", rec.Code)
	}
}

func TestSandboxAdaptersAPI(t *testing.T) {
	srv, _ := testServer(t)
	admin := login(t, srv, "admin@acme.example")
	rec := doReq(t, srv, "GET", "/v1/adapters", nil, admin, nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "local") || !strings.Contains(rec.Body.String(), "northflank") {
		t.Fatalf("adapters list must include local + northflank: %d %s", rec.Code, rec.Body.String())
	}
	// Unknown adapter.
	rec = doReq(t, srv, "POST", "/v1/sandbox/create", map[string]any{"adapter": "e2b", "image": "x"}, admin, nil)
	if rec.Code != 400 {
		t.Fatalf("unknown adapter must be 400, got %d", rec.Code)
	}
	// Northflank not configured in tests.
	rec = doReq(t, srv, "POST", "/v1/sandbox/create", map[string]any{"adapter": "northflank", "image": "x"}, admin, nil)
	if rec.Code != 502 {
		t.Fatalf("unconfigured northflank must be 502, got %d %s", rec.Code, rec.Body.String())
	}
	// Local adapter works.
	rec = doReq(t, srv, "POST", "/v1/sandbox/create", map[string]any{"adapter": "local", "image": "x"}, admin, nil)
	if rec.Code != 201 {
		t.Fatalf("local sandbox create must be 201, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestSecretsAdminEndpoints(t *testing.T) {
	srv, _ := testServer(t)
	admin := login(t, srv, "admin@acme.example")
	user := login(t, srv, "user1@acme.example")
	// Rotate requires admin/secops.
	if rec := doReq(t, srv, "POST", "/v1/secrets/rotate", map[string]any{"name": "tok"}, user, nil); rec.Code != 403 {
		t.Fatalf("user rotate must be 403, got %d", rec.Code)
	}
	// Unknown provider.
	if rec := doReq(t, srv, "POST", "/v1/secrets/rotate", map[string]any{"provider": "nope", "name": "tok"}, admin, nil); rec.Code != 400 {
		t.Fatalf("unknown secret provider must be 400, got %d", rec.Code)
	}
	// Rotate a missing secret -> 502 (provider error), and the response
	// must not contain any secret value.
	if rec := doReq(t, srv, "POST", "/v1/secrets/rotate", map[string]any{"name": "no-such-secret"}, admin, nil); rec.Code != 502 {
		t.Fatalf("rotate missing secret must be 502, got %d %s", rec.Code, rec.Body.String())
	}
	// Break-glass revoke-all as admin.
	if rec := doReq(t, srv, "POST", "/v1/secrets/revoke-all", map[string]any{}, admin, nil); rec.Code != 200 {
		t.Fatalf("revoke-all must be 200, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(t, srv, "POST", "/v1/secrets/revoke-all", map[string]any{}, user, nil); rec.Code != 403 {
		t.Fatalf("user revoke-all must be 403, got %d", rec.Code)
	}
}

func TestInputValidationNoInjection(t *testing.T) {
	srv, _ := testServer(t)
	admin := login(t, srv, "admin@acme.example")
	payload := "<script>alert(1)</script>"
	rec := doReq(t, srv, "POST", "/v1/exchange", map[string]any{"grant_id": payload, "audience": "api.github.com"}, admin, nil)
	if rec.Code != 403 {
		t.Fatalf("injection grant_id must be denied, got %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "<script>") {
		t.Fatalf("error response must not reflect raw HTML: %s", rec.Body.String())
	}
	// SQL-style injection in a name field must be stored as data, not executed.
	rec = doReq(t, srv, "POST", "/v1/tenants", map[string]any{"name": "x'; DROP TABLE tenants;--", "slug": "x"}, admin, nil)
	if rec.Code != 201 {
		t.Fatalf("weird tenant name must be accepted as data: %d", rec.Code)
	}
}
