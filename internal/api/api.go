// Package api implements the versioned REST API, the web UI handlers and
// the gateway proxy endpoint. All state goes through store.DB; all
// credential minting goes through broker.Broker; all call decisions go
// through policy.Evaluate via the broker.
package api

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/adapters"
	"github.com/tohyongcheng/agentic-identity-platform/internal/auth"
	"github.com/tohyongcheng/agentic-identity-platform/internal/broker"
	"github.com/tohyongcheng/agentic-identity-platform/internal/gateway"
	"github.com/tohyongcheng/agentic-identity-platform/internal/policy"
	"github.com/tohyongcheng/agentic-identity-platform/internal/secrets"
	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
	"github.com/tohyongcheng/agentic-identity-platform/internal/vault"
)

type Server struct {
	DB              *store.DB
	Vault           *vault.Vault
	Broker          *broker.Broker
	Sessions        *auth.SessionManager
	Adapters        *adapters.Registry
	Providers       map[string]*auth.Provider
	DevLoginEnabled bool
	Mode            string // "server" | "local" (laptop)
	TeamServer      string // team server URL for audit sync in local mode; "" = none
	GatewayKey      string // shared secret for gateway callers; empty = session auth only
	KeychainStatus  string
	// Secrets is the pluggable secret-provider registry. Admin-only
	// rotate / revoke-all endpoints use it; no endpoint ever returns
	// a secret value.
	Secrets *secrets.Registry
}

func NewID(prefix string) string {
	b := make([]byte, 8)
	rand.Read(b)
	return prefix + "_" + hex.EncodeToString(b)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]string{"error": code, "message": msg})
}

func (s *Server) decode(r *http.Request, v any) error {
	return json.NewDecoder(r.Body).Decode(v)
}

func (s *Server) me(r *http.Request) *store.User { return s.Sessions.CurrentUser(r, s.DB) }

func (s *Server) requireAuth(w http.ResponseWriter, r *http.Request) *store.User {
	u := s.me(r)
	if u == nil {
		writeErr(w, http.StatusUnauthorized, "unauthenticated", "login required")
		return nil
	}
	return u
}

func (s *Server) requireRole(w http.ResponseWriter, r *http.Request, roles ...store.Role) *store.User {
	u := s.requireAuth(w, r)
	if u == nil {
		return nil
	}
	if !auth.RequireRole(u, roles...) {
		writeErr(w, http.StatusForbidden, "forbidden", "role not permitted for this operation")
		return nil
	}
	return u
}

// gatewayAuth allows either a logged-in session or the gateway shared key.
// Exchange/mint are gateway calls in production; in v0.1 dev they also
// accept a session so the UI demo can call them.
func (s *Server) gatewayAuth(w http.ResponseWriter, r *http.Request) bool {
	if s.GatewayKey != "" && r.Header.Get("X-AIP-Gateway-Key") == s.GatewayKey {
		return true
	}
	if s.me(r) != nil {
		return true
	}
	writeErr(w, http.StatusUnauthorized, "unauthenticated", "gateway key or login required")
	return false
}

// gatewayAuthStrict is gatewayAuth, but when a gateway key is configured
// a session alone is NOT enough: credential-minting endpoints must be
// called by the trusted gateway only. With no key configured (dev),
// session auth is accepted so the UI demo works.
func (s *Server) gatewayAuthStrict(w http.ResponseWriter, r *http.Request) bool {
	if s.GatewayKey != "" {
		if r.Header.Get("X-AIP-Gateway-Key") == s.GatewayKey {
			return true
		}
		writeErr(w, http.StatusUnauthorized, "unauthenticated", "gateway key required")
		return false
	}
	return s.gatewayAuth(w, r)
}

func (s *Server) audit(u *store.User, tenantID, action, decision, detail string) {
	actor := "anonymous"
	if u != nil {
		actor = u.Email
	}
	s.DB.AuditAppend(&store.AuditEvent{ID: NewID("evt"), Timestamp: time.Now(), TenantID: tenantID, Actor: actor, Action: action, Decision: decision, Detail: detail})
}

// --- health / meta ---

func (s *Server) Health(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"status": "ok", "mode": s.Mode, "version": "0.1.0"})
}

func (s *Server) LocalStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{
		"mode": s.Mode, "keychain_backend": s.KeychainStatus,
		"team_server": s.TeamServer, "audit_sync": s.TeamServer != "",
		"note": "Local mode: laptop is a trusted device, not a sandbox host. See docs/laptop.md.",
	})
}

func (s *Server) ListAdapters(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"adapters": s.Adapters.Profiles()})
}

// --- auth ---

func (s *Server) DevLogin(w http.ResponseWriter, r *http.Request) {
	if !s.DevLoginEnabled {
		writeErr(w, 403, "dev_login_disabled", "dev login is disabled; configure an OIDC provider")
		return
	}
	var body struct {
		Email string `json:"email"`
	}
	if err := s.decode(r, &body); err != nil || body.Email == "" {
		writeErr(w, 400, "bad_request", "email required")
		return
	}
	// Find or create the user in the demo tenant.
	var u *store.User
	for _, cand := range s.DB.Users {
		if cand.Email == body.Email {
			u = cand
			break
		}
	}
	if u == nil {
		writeErr(w, 404, "user_not_found", "no such user — use a seeded demo user (admin@acme.example) or log in via OIDC")
		return
	}
	s.Sessions.SetCookie(w, u.ID)
	s.audit(u, u.TenantID, "login", "allow", "dev login")
	writeJSON(w, 200, map[string]any{"user": u})
}

func (s *Server) Me(w http.ResponseWriter, r *http.Request) {
	u := s.requireAuth(w, r)
	if u == nil {
		return
	}
	writeJSON(w, 200, map[string]any{"user": u})
}

func (s *Server) Logout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: "aip_session", Value: "", Path: "/", MaxAge: -1})
	writeJSON(w, 200, map[string]any{"ok": true})
}

// OIDC login: redirect to provider; callback exchanges the code.
func (s *Server) OIDCLogin(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("provider")
	if name == "" {
		name = "generic"
	}
	p, ok := s.Providers[name]
	if !ok {
		writeErr(w, 400, "unknown_provider", "no OIDC provider configured with that name; configure AIP_OIDC_* (see docs/idp.md)")
		return
	}
	state := NewID("st")
	verifier := NewID("cv")
	challenge := auth.CodeChallengeS256(verifier)
	http.SetCookie(w, &http.Cookie{Name: "aip_oauth_state", Value: state, Path: "/", HttpOnly: true})
	http.SetCookie(w, &http.Cookie{Name: "aip_oauth_verifier", Value: verifier, Path: "/", HttpOnly: true})
	http.Redirect(w, r, p.AuthURLFor(state, challenge), http.StatusFound)
}

func (s *Server) OIDCCallback(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("provider")
	if name == "" {
		name = "generic"
	}
	p, ok := s.Providers[name]
	if !ok {
		writeErr(w, 400, "unknown_provider", "no OIDC provider configured")
		return
	}
	code := r.URL.Query().Get("code")
	if code == "" {
		writeErr(w, 400, "bad_request", "missing code")
		return
	}
	vc, _ := r.Cookie("aip_oauth_verifier")
	verifier := ""
	if vc != nil {
		verifier = vc.Value
	}
	email, name2, sub, err := p.ExchangeCode(code, verifier)
	if err != nil {
		writeErr(w, 502, "oidc_exchange_failed", err.Error())
		return
	}
	var u *store.User
	for _, cand := range s.DB.Users {
		if cand.Email == email || (sub != "" && cand.Subject == sub) {
			u = cand
			break
		}
	}
	if u == nil {
		writeErr(w, 403, "user_not_provisioned", "OIDC login succeeded but no platform user exists for "+email+" — provision via SCIM or a tenant admin")
		return
	}
	u.Subject = sub
	u.Name = name2
	s.Sessions.SetCookie(w, u.ID)
	s.audit(u, u.TenantID, "login", "allow", "oidc provider="+name)
	http.Redirect(w, r, "/ui", http.StatusFound)
}

// SCIM stub: honest 501, not a fake implementation (see docs/idp.md).
func (s *Server) SCIMUsers(w http.ResponseWriter, r *http.Request) {
	writeErr(w, http.StatusNotImplemented, "scim_not_implemented", "SCIM provisioning is not implemented in v0.1 — see docs/idp.md for the design and the manual provisioning path")
}

// --- broker endpoints ---

func (s *Server) Exchange(w http.ResponseWriter, r *http.Request) {
	if !s.gatewayAuthStrict(w, r) {
		return
	}
	var req broker.ExchangeRequest
	if err := s.decode(r, &req); err != nil {
		writeErr(w, 400, "bad_request", err.Error())
		return
	}
	res, err := s.Broker.Exchange(req)
	if err != nil {
		writeErr(w, 403, "exchange_denied", err.Error())
		return
	}
	// Never include a refresh token in the response (there is none here by design).
	writeJSON(w, 200, res)
}

func (s *Server) Mint(w http.ResponseWriter, r *http.Request) {
	if !s.gatewayAuthStrict(w, r) {
		return
	}
	var body struct {
		TenantID   string `json:"tenant_id"`
		AgentID    string `json:"agent_id"`
		Kind       string `json:"kind"`
		TTLSeconds int    `json:"ttl_seconds"`
	}
	if err := s.decode(r, &body); err != nil {
		writeErr(w, 400, "bad_request", err.Error())
		return
	}
	if body.TTLSeconds <= 0 || body.TTLSeconds > 3600 {
		body.TTLSeconds = 900
	}
	lease, err := s.Broker.MintLease(body.TenantID, body.AgentID, body.Kind, time.Duration(body.TTLSeconds)*time.Second)
	if err != nil {
		writeErr(w, 500, "mint_failed", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"lease_id": lease.ID, "kind": lease.Kind, "expires_at": lease.ExpiresAt, "value": lease.Value, "note": "value is shown once; it is not persisted"})
}

func (s *Server) Revoke(w http.ResponseWriter, r *http.Request) {
	u := s.requireRole(w, r, store.RoleTenantAdmin, store.RoleSecOps, store.RoleTeamAdmin)
	if u == nil {
		return
	}
	var body struct {
		Kind   string `json:"kind"`
		ID     string `json:"id"`
		Reason string `json:"reason"`
	}
	if err := s.decode(r, &body); err != nil {
		writeErr(w, 400, "bad_request", err.Error())
		return
	}
	// Cross-tenant guard: a caller may only revoke objects in their own
	// tenant. Unknown IDs keep the old behaviour (0 affected) so the
	// endpoint does not leak whether an ID exists in another tenant.
	if !s.revokeTargetInTenant(body.Kind, body.ID, u.TenantID) {
		writeErr(w, 403, "forbidden", "revoke target is in another tenant")
		return
	}
	n, err := s.Broker.Revoke(body.Kind, body.ID, body.Reason)
	if err != nil {
		writeErr(w, 400, "bad_request", err.Error())
		return
	}
	s.audit(u, "", "revoke", "allow", fmt.Sprintf("%s %s (%d affected): %s", body.Kind, body.ID, n, body.Reason))
	writeJSON(w, 200, map[string]any{"revoked": n})
}

// revokeTargetInTenant reports whether a revoke target exists and is in
// the caller's tenant (true), or does not exist at all (true — the
// caller learns nothing), or exists in another tenant (false).
func (s *Server) revokeTargetInTenant(kind, id, tenantID string) bool {
	switch kind {
	case "grant":
		if g, ok := s.DB.Grants[id]; ok {
			return g.TenantID == tenantID
		}
	case "session":
		if sess, ok := s.DB.Sessions[id]; ok {
			return sess.TenantID == tenantID
		}
	case "agent":
		if a, ok := s.DB.Agents[id]; ok {
			return a.TenantID == tenantID
		}
	case "user":
		if usr, ok := s.DB.Users[id]; ok {
			return usr.TenantID == tenantID
		}
	}
	return true
}

// --- gateway proxy ---

func (s *Server) GatewayCall(w http.ResponseWriter, r *http.Request) {
	if !s.gatewayAuthStrict(w, r) {
		return
	}
	var body struct {
		GrantID     string `json:"grant_id"`
		AgentID     string `json:"agent_id"`
		SessionID   string `json:"session_id"`
		Audience    string `json:"audience"`
		Method      string `json:"method"`
		URL         string `json:"url"`
		Tool        string `json:"tool"`
		Placeholder string `json:"placeholder"`
	}
	if err := s.decode(r, &body); err != nil {
		writeErr(w, 400, "bad_request", err.Error())
		return
	}
	if body.Method == "" {
		body.Method = "GET"
	}
	if body.Placeholder == "" {
		body.Placeholder = "oa_cred_demo_xxx"
	}
	// Policy check first (fail closed), then exchange, then call.
	grant, ok := s.DB.Grants[body.GrantID]
	if !ok {
		writeErr(w, 403, "grant_not_found", "grant not found")
		return
	}
	dec := policy.Evaluate(s.policiesFor(grant.TenantID), policy.Request{AgentID: body.AgentID, SessionID: body.SessionID, TenantID: grant.TenantID, GrantID: grant.ID, Tool: body.Tool, Destination: body.Audience})
	if dec.Decision != policy.Allow {
		s.DB.AuditAppend(&store.AuditEvent{ID: NewID("evt"), Timestamp: time.Now(), TenantID: grant.TenantID, Actor: body.AgentID, GrantID: grant.ID, Action: "gateway_call", Tool: body.Tool, Destination: body.Audience, Decision: "deny", Detail: dec.Reason})
		writeErr(w, 403, "policy_denied", dec.Reason)
		return
	}
	ex, err := s.Broker.Exchange(broker.ExchangeRequest{AgentID: body.AgentID, SessionID: body.SessionID, GrantID: body.GrantID, Audience: body.Audience, Tool: body.Tool})
	if err != nil {
		writeErr(w, 403, "exchange_denied", err.Error())
		return
	}
	status, respBody, err := gateway.CallChecked(http.DefaultClient, body.Method, body.URL, body.Audience, ex.AccessToken, body.Placeholder)
	if err != nil {
		writeErr(w, 502, "upstream_failed", err.Error())
		return
	}
	s.DB.AuditAppend(&store.AuditEvent{ID: NewID("evt"), Timestamp: time.Now(), TenantID: grant.TenantID, Actor: body.AgentID, GrantID: grant.ID, Action: "gateway_call", Tool: body.Tool, Destination: body.Audience, Decision: "allow", Detail: fmt.Sprintf("upstream %d, token redacted to placeholder", status)})
	writeJSON(w, 200, map[string]any{"status": status, "body": string(respBody), "demo": ex.Demo})
}

func (s *Server) policiesFor(tenantID string) []*store.Policy {
	var out []*store.Policy
	for _, p := range s.DB.Policies {
		if p.TenantID == tenantID {
			out = append(out, p)
		}
	}
	return out
}

// --- generic CRUD helpers ---

func (s *Server) listTenants(w http.ResponseWriter, r *http.Request) {
	u := s.requireAuth(w, r)
	if u == nil {
		return
	}
	var out []*store.Tenant
	for _, t := range s.DB.Tenants {
		if u.Role == store.RoleTenantAdmin || u.Role == store.RoleSecOps || u.Role == store.RoleAuditor || t.ID == u.TenantID {
			out = append(out, t)
		}
	}
	writeJSON(w, 200, map[string]any{"tenants": out})
}

func (s *Server) createTenant(w http.ResponseWriter, r *http.Request) {
	u := s.requireRole(w, r, store.RoleTenantAdmin, store.RoleSecOps)
	if u == nil {
		return
	}
	var body struct {
		Name string `json:"name"`
		Slug string `json:"slug"`
	}
	if err := s.decode(r, &body); err != nil || body.Name == "" {
		writeErr(w, 400, "bad_request", "name required")
		return
	}
	t := &store.Tenant{ID: NewID("tnt"), Name: body.Name, Slug: body.Slug, CreatedAt: time.Now()}
	s.DB.Tenants[t.ID] = t
	s.audit(u, t.ID, "tenant_create", "allow", t.Name)
	writeJSON(w, 201, t)
}

func (s *Server) listGeneric(w http.ResponseWriter, r *http.Request, kind string) {
	u := s.requireAuth(w, r)
	if u == nil {
		return
	}
	switch kind {
	case "teams":
		var out []*store.Team
		for _, t := range s.DB.Teams {
			if t.TenantID == u.TenantID {
				out = append(out, t)
			}
		}
		writeJSON(w, 200, map[string]any{"teams": out})
	case "agents":
		var out []*store.Agent
		for _, a := range s.DB.Agents {
			if a.TenantID == u.TenantID {
				out = append(out, a)
			}
		}
		writeJSON(w, 200, map[string]any{"agents": out})
	case "grants":
		var out []*store.Grant
		for _, g := range s.DB.Grants {
			if g.TenantID == u.TenantID && (u.Role != store.RoleUser || g.UserID == u.ID) {
				out = append(out, g)
			}
		}
		writeJSON(w, 200, map[string]any{"grants": out})
	case "connections":
		var out []map[string]any
		for _, c := range s.DB.Connections {
			if c.TenantID == u.TenantID && (u.Role != store.RoleUser || c.UserID == u.ID) {
				// NEVER expose the encrypted refresh token via the list API.
				out = append(out, map[string]any{"id": c.ID, "tenant_id": c.TenantID, "user_id": c.UserID, "provider": c.Provider, "scopes": c.Scopes, "created_at": c.CreatedAt})
			}
		}
		writeJSON(w, 200, map[string]any{"connections": out})
	case "policies":
		writeJSON(w, 200, map[string]any{"policies": s.policiesFor(u.TenantID)})
	case "audit":
		writeJSON(w, 200, map[string]any{"audit": s.DB.AuditList(u.TenantID, 200)})
	}
}

func (s *Server) createGrant(w http.ResponseWriter, r *http.Request) {
	u := s.requireAuth(w, r)
	if u == nil {
		return
	}
	var body struct {
		AgentID       string   `json:"agent_id"`
		PermissionSet string   `json:"permission_set"`
		Permissions   []string `json:"permissions"`
		Services      []string `json:"services"`
		ExpiresInDays int      `json:"expires_in_days"`
	}
	if err := s.decode(r, &body); err != nil || body.AgentID == "" {
		writeErr(w, 400, "bad_request", "agent_id required")
		return
	}
	if body.ExpiresInDays <= 0 {
		body.ExpiresInDays = 90
	}
	g := &store.Grant{ID: NewID("grt"), TenantID: u.TenantID, UserID: u.ID, AgentID: body.AgentID,
		PermissionSet: body.PermissionSet, Permissions: body.Permissions, Services: body.Services,
		ExpiresAt: time.Now().AddDate(0, 0, body.ExpiresInDays), CreatedAt: time.Now()}
	s.DB.Grants[g.ID] = g
	s.audit(u, u.TenantID, "grant_create", "allow", g.PermissionSet)
	writeJSON(w, 201, g)
}

func (s *Server) createConnection(w http.ResponseWriter, r *http.Request) {
	u := s.requireAuth(w, r)
	if u == nil {
		return
	}
	var body struct {
		Provider     string   `json:"provider"`
		RefreshToken string   `json:"refresh_token"`
		Scopes       []string `json:"scopes"`
	}
	if err := s.decode(r, &body); err != nil || body.Provider == "" || body.RefreshToken == "" {
		writeErr(w, 400, "bad_request", "provider and refresh_token required")
		return
	}
	enc, err := s.Vault.EncryptRefresh(u.TenantID, body.RefreshToken)
	if err != nil {
		writeErr(w, 500, "vault_failed", err.Error())
		return
	}
	c := &store.Connection{ID: NewID("con"), TenantID: u.TenantID, UserID: u.ID, Provider: body.Provider,
		EncryptedRefresh: enc, KeyID: s.Vault.KeyID(), Scopes: body.Scopes, CreatedAt: time.Now()}
	s.DB.Connections[c.ID] = c
	s.audit(u, u.TenantID, "connection_create", "allow", "provider="+body.Provider)
	// Response never contains the refresh token, encrypted or otherwise.
	writeJSON(w, 201, map[string]any{"id": c.ID, "provider": c.Provider, "scopes": c.Scopes, "created_at": c.CreatedAt})
}

func (s *Server) createTeam(w http.ResponseWriter, r *http.Request) {
	u := s.requireRole(w, r, store.RoleTenantAdmin, store.RoleTeamAdmin, store.RoleSecOps)
	if u == nil {
		return
	}
	var body struct {
		Name string `json:"name"`
	}
	if err := s.decode(r, &body); err != nil || body.Name == "" {
		writeErr(w, 400, "bad_request", "name required")
		return
	}
	t := &store.Team{ID: NewID("team"), TenantID: u.TenantID, Name: body.Name}
	s.DB.Teams[t.ID] = t
	writeJSON(w, 201, t)
}

func (s *Server) createPolicy(w http.ResponseWriter, r *http.Request) {
	u := s.requireRole(w, r, store.RoleTenantAdmin, store.RoleSecOps, store.RoleTeamAdmin)
	if u == nil {
		return
	}
	var p store.Policy
	if err := s.decode(r, &p); err != nil {
		writeErr(w, 400, "bad_request", err.Error())
		return
	}
	p.ID = NewID("pol")
	p.TenantID = u.TenantID
	p.Enabled = true
	s.DB.Policies[p.ID] = &p
	writeJSON(w, 201, &p)
}

// --- secrets (admin only, broker-only reads) ---

// RotateSecret rotates a named secret via the configured provider.
// The response contains only the name and new version — never a value.
func (s *Server) RotateSecret(w http.ResponseWriter, r *http.Request) {
	u := s.requireRole(w, r, store.RoleTenantAdmin, store.RoleSecOps)
	if u == nil {
		return
	}
	var body struct {
		Provider string `json:"provider"`
		Name     string `json:"name"`
	}
	if err := s.decode(r, &body); err != nil || body.Name == "" {
		writeErr(w, 400, "bad_request", "name required")
		return
	}
	p, err := s.secretProvider(body.Provider)
	if err != nil {
		writeErr(w, 400, "bad_request", err.Error())
		return
	}
	sec, err := p.Rotate(u.TenantID, body.Name)
	if err != nil {
		writeErr(w, 502, "rotate_failed", err.Error())
		return
	}
	s.audit(u, u.TenantID, "secret_rotate", "allow", "provider="+p.Name()+" name="+body.Name)
	writeJSON(w, 200, map[string]any{"name": sec.Name, "version": sec.Version, "provider": p.Name()})
}

// RevokeAllSecrets is break-glass: revoke every lease / secret for the
// caller's tenant via the configured provider.
func (s *Server) RevokeAllSecrets(w http.ResponseWriter, r *http.Request) {
	u := s.requireRole(w, r, store.RoleTenantAdmin, store.RoleSecOps)
	if u == nil {
		return
	}
	var body struct {
		Provider string `json:"provider"`
	}
	_ = s.decode(r, &body)
	p, err := s.secretProvider(body.Provider)
	if err != nil {
		writeErr(w, 400, "bad_request", err.Error())
		return
	}
	n, err := p.RevokeAll(u.TenantID)
	if err != nil {
		writeErr(w, 502, "revoke_all_failed", err.Error())
		return
	}
	s.audit(u, u.TenantID, "secret_revoke_all", "allow", fmt.Sprintf("provider=%s revoked=%d", p.Name(), n))
	writeJSON(w, 200, map[string]any{"revoked": n, "provider": p.Name()})
}

func (s *Server) secretProvider(name string) (secrets.SecretProvider, error) {
	if s.Secrets == nil {
		return nil, fmt.Errorf("no secret provider registry configured")
	}
	if name == "" {
		return s.Secrets.Default()
	}
	p, ok := s.Secrets.Get(name)
	if !ok {
		return nil, fmt.Errorf("unknown secret provider %q", name)
	}
	return p, nil
}

// --- sandbox adapters ---

func (s *Server) sandboxCreate(w http.ResponseWriter, r *http.Request) {
	u := s.requireAuth(w, r)
	if u == nil {
		return
	}
	var body struct {
		Adapter string `json:"adapter"`
		Image   string `json:"image"`
	}
	if err := s.decode(r, &body); err != nil || body.Adapter == "" {
		writeErr(w, 400, "bad_request", "adapter required")
		return
	}
	a, ok := s.Adapters.Get(body.Adapter)
	if !ok {
		writeErr(w, 400, "unknown_adapter", "unknown adapter: "+body.Adapter)
		return
	}
	sid := NewID("ses")
	s.DB.Sessions[sid] = &store.Session{ID: sid, TenantID: u.TenantID, UserID: u.ID, CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}
	runtimeID, err := a.Create(sid, u.TenantID, body.Image)
	if err != nil {
		writeErr(w, 502, "adapter_failed", err.Error())
		return
	}
	egress, _ := a.RouteEgress(sid)
	writeJSON(w, 201, map[string]any{"session_id": sid, "runtime_id": runtimeID, "adapter": a.Name(), "egress": egress, "profile": a.Profile()})
}

func (s *Server) sandboxDestroy(w http.ResponseWriter, r *http.Request) {
	u := s.requireAuth(w, r)
	if u == nil {
		return
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) < 4 {
		writeErr(w, 400, "bad_request", "session id required")
		return
	}
	sid := parts[3]
	adapterName := r.URL.Query().Get("adapter")
	if adapterName == "" {
		adapterName = "local"
	}
	a, ok := s.Adapters.Get(adapterName)
	if !ok {
		writeErr(w, 400, "unknown_adapter", adapterName)
		return
	}
	if err := a.Destroy(sid); err != nil {
		writeErr(w, 502, "adapter_failed", err.Error())
		return
	}
	if sess, ok := s.DB.Sessions[sid]; ok {
		sess.Revoked = true
	}
	writeJSON(w, 200, map[string]any{"ok": true, "session_id": sid})
}

// Routes registers all routes on mux.
func (s *Server) Routes(mux *http.ServeMux) {
	mux.HandleFunc("/healthz", s.Health)
	mux.HandleFunc("/v1/local/status", s.LocalStatus)
	mux.HandleFunc("/v1/adapters", s.ListAdapters)
	mux.HandleFunc("/auth/dev-login", s.DevLogin)
	mux.HandleFunc("/auth/login", s.OIDCLogin)
	mux.HandleFunc("/auth/callback", s.OIDCCallback)
	mux.HandleFunc("/auth/logout", s.Logout)
	mux.HandleFunc("/v1/me", s.Me)
	mux.HandleFunc("/scim/v2/Users", s.SCIMUsers)

	mux.HandleFunc("/v1/exchange", s.Exchange)
	mux.HandleFunc("/v1/mint", s.Mint)
	mux.HandleFunc("/v1/revoke", s.Revoke)
	mux.HandleFunc("/v1/gateway/call", s.GatewayCall)
	mux.HandleFunc("/v1/secrets/rotate", s.RotateSecret)
	mux.HandleFunc("/v1/secrets/revoke-all", s.RevokeAllSecrets)

	mux.HandleFunc("/v1/tenants", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			s.createTenant(w, r)
		} else {
			s.listTenants(w, r)
		}
	})
	mux.HandleFunc("/v1/teams", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			s.createTeam(w, r)
		} else {
			s.listGeneric(w, r, "teams")
		}
	})
	mux.HandleFunc("/v1/agents", func(w http.ResponseWriter, r *http.Request) { s.listGeneric(w, r, "agents") })
	mux.HandleFunc("/v1/policies", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			s.createPolicy(w, r)
		} else {
			s.listGeneric(w, r, "policies")
		}
	})
	mux.HandleFunc("/v1/audit", func(w http.ResponseWriter, r *http.Request) { s.listGeneric(w, r, "audit") })
	mux.HandleFunc("/v1/grants", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			s.createGrant(w, r)
		} else {
			s.listGeneric(w, r, "grants")
		}
	})
	mux.HandleFunc("/v1/connections", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			s.createConnection(w, r)
		} else {
			s.listGeneric(w, r, "connections")
		}
	})
	mux.HandleFunc("/v1/sandbox/create", s.sandboxCreate)
	mux.HandleFunc("/v1/sandbox/", s.sandboxDestroy)
}
