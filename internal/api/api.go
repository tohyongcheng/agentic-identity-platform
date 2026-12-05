// Package api implements the versioned REST API, the web UI handlers and
// the gateway proxy endpoint. All state goes through store.DB; all
// credential minting goes through broker.Broker; all call decisions go
// through policy.Evaluate via the broker.
package api

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/adapters"
	"github.com/tohyongcheng/agentic-identity-platform/internal/attest"
	"github.com/tohyongcheng/agentic-identity-platform/internal/auditsync"
	"github.com/tohyongcheng/agentic-identity-platform/internal/auth"
	"github.com/tohyongcheng/agentic-identity-platform/internal/broker"
	"github.com/tohyongcheng/agentic-identity-platform/internal/gateway"
	"github.com/tohyongcheng/agentic-identity-platform/internal/oauthproviders"
	"github.com/tohyongcheng/agentic-identity-platform/internal/observability"
	"github.com/tohyongcheng/agentic-identity-platform/internal/policy"
	"github.com/tohyongcheng/agentic-identity-platform/internal/scim"
	"github.com/tohyongcheng/agentic-identity-platform/internal/secrets"
	"github.com/tohyongcheng/agentic-identity-platform/internal/signals"
	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
	"github.com/tohyongcheng/agentic-identity-platform/internal/vault"
)

type Server struct {
	DB        store.Store
	Vault     *vault.Vault
	Broker    *broker.Broker
	Sessions  *auth.SessionManager
	Adapters  *adapters.Registry
	Providers map[string]*auth.Provider
	// OAuthProviders are the real OAuth 2.0 providers (github/google/
	// slack) for the connect flow and for broker minting.
	OAuthProviders map[string]*oauthproviders.Provider
	// SCIM is the SCIM 2.0 service; nil when SCIM is not configured.
	SCIM *scim.Service
	// AuditSync pushes local audit events to the team server (local
	// mode); nil when no team server is configured.
	AuditSync *auditsync.Syncer
	// SyncToken is the bearer token accepted by POST /v1/audit/sync.
	SyncToken string
	// SIEMExporter is the configured SIEM sink (file and/or webhook).
	// Nil when no SIEM is configured; the store's exporter is set
	// from this in main. Export failures never fail the call that
	// produced the event — see internal/audit.
	SIEMExporter    store.AuditExporter
	DevLoginEnabled bool
	Mode            string // "server" | "local" (laptop)
	TeamServer      string // team server URL for audit sync in local mode; "" = none
	GatewayKey      string // shared secret for gateway callers; empty = session auth only
	KeychainStatus  string
	// Secrets is the pluggable secret-provider registry. Admin-only
	// rotate / revoke-all endpoints use it; no endpoint ever returns
	// a secret value.
	Secrets *secrets.Registry
	// PDP is the policy decision point for gateway calls.
	// Nil means the built-in engine (policy.BuiltinPDP).
	PDP policy.PDP
	// Attestor, when set, is used by the /v1/attest endpoint.
	Attestor attest.Attestor
	// Signals is the SSF/CAEP hub (v0.4d); nil means no signalling.
	Signals *signals.Hub
	// SSFSecret is the shared HMAC secret for signing/verifying
	// SSF SETs. Empty means the receiver refuses all signals.
	SSFSecret []byte
	// Obs is the observability provider (nil = no-op).
	Obs *observability.Provider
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
	writeJSON(w, 200, map[string]any{"status": "ok", "mode": s.Mode, "version": observability.Version, "observability": s.Obs.Status()})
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
	// Find the user in any tenant (dev login is for seeded demo users).
	u, _ := s.DB.UserByEmail("", body.Email)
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
	if cand, ok := s.DB.UserByEmail("", email); ok {
		u = cand
	} else if sub != "" {
		u, _ = s.DB.UserBySubject("", sub)
	}
	if u == nil {
		writeErr(w, 403, "user_not_provisioned", "OIDC login succeeded but no platform user exists for "+email+" — provision via SCIM or a tenant admin")
		return
	}
	u.Subject = sub
	u.Name = name2
	_ = s.DB.PutUser(u) // persist OIDC subject (no-op for the file DB's pointer aliasing)
	s.Sessions.SetCookie(w, u.ID)
	s.audit(u, u.TenantID, "login", "allow", "oidc provider="+name)
	http.Redirect(w, r, "/ui", http.StatusFound)
}

// SCIM is implemented in scim.go (SCIMUsers / SCIMUserByID /
// SCIMGroups) using the internal/scim service. The old 501 stub was
// removed in v0.3; see docs/idp.md.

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
		var stepUp *broker.StepUpError
		if errors.As(err, &stepUp) {
			// v0.4a: not a denial — a pending approval was created.
			// The caller gets it approved, then retries with
			// approval_id set.
			writeJSON(w, 202, map[string]any{
				"step_up_required": true, "approval_id": stepUp.ApprovalID,
				"reason": stepUp.Reason,
			})
			return
		}
		var rl *broker.RateLimitError
		if errors.As(err, &rl) {
			// v0.4b: a rate-limit breach is 429, not 403 — the
			// caller may retry after Retry-After seconds.
			writeRateLimitErr(w, err)
			return
		}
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
		if g, ok := s.DB.Grant(id); ok {
			return g.TenantID == tenantID
		}
	case "session":
		if sess, ok := s.DB.Session(id); ok {
			return sess.TenantID == tenantID
		}
	case "agent":
		if a, ok := s.DB.Agent(id); ok {
			return a.TenantID == tenantID
		}
	case "user":
		if usr, ok := s.DB.User(id); ok {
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
		// ApprovalID resumes a call whose step-up approval was
		// granted (v0.4a). Without it, a step-up returns 202 with
		// the new approval's ID instead of performing the call.
		ApprovalID string         `json:"approval_id,omitempty"`
		Arguments  map[string]any `json:"arguments,omitempty"`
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
	// With an approval ID the PDP is skipped: the human already
	// decided this exact call, and the broker validates the
	// approval's binding instead.
	grant, ok := s.DB.Grant(body.GrantID)
	if !ok {
		writeErr(w, 403, "grant_not_found", "grant not found")
		return
	}
	exchangeReq := broker.ExchangeRequest{AgentID: body.AgentID, SessionID: body.SessionID, GrantID: body.GrantID, Audience: body.Audience, Tool: body.Tool, Arguments: body.Arguments, ApprovalID: body.ApprovalID,
		// v0.4b: describe the downstream call so the broker can
		// mint a DPoP proof bound to it.
		DownstreamMethod: body.Method, DownstreamURL: body.URL}
	if body.ApprovalID == "" {
		dec := s.pdp().Evaluate(s.policiesFor(grant.TenantID), policy.Request{AgentID: body.AgentID, SessionID: body.SessionID, TenantID: grant.TenantID, GrantID: grant.ID, Tool: body.Tool, Destination: body.Audience})
		if dec.Decision == policy.StepUp {
			// Delegate to Exchange: it creates the pending
			// approval and returns a StepUpError carrying its ID.
			_, err := s.Broker.Exchange(exchangeReq)
			var stepUp *broker.StepUpError
			if errors.As(err, &stepUp) {
				writeJSON(w, 202, map[string]any{
					"step_up_required": true, "approval_id": stepUp.ApprovalID,
					"reason": stepUp.Reason,
				})
				return
			}
			writeErr(w, 403, "policy_denied", dec.Reason)
			return
		}
		if dec.Decision != policy.Allow {
			s.DB.AuditAppend(&store.AuditEvent{ID: NewID("evt"), Timestamp: time.Now(), TenantID: grant.TenantID, Actor: body.AgentID, GrantID: grant.ID, PermissionSet: grant.PermissionSet, Action: "gateway_call", Tool: body.Tool, Destination: body.Audience, Arguments: store.RedactArguments(body.Arguments), Decision: "deny", Detail: dec.Reason})
			writeErr(w, 403, "policy_denied", dec.Reason)
			return
		}
	}
	ex, err := s.Broker.Exchange(exchangeReq)
	if err != nil {
		var stepUp *broker.StepUpError
		if errors.As(err, &stepUp) {
			writeJSON(w, 202, map[string]any{
				"step_up_required": true, "approval_id": stepUp.ApprovalID,
				"reason": stepUp.Reason,
			})
			return
		}
		var rl *broker.RateLimitError
		if errors.As(err, &rl) {
			writeRateLimitErr(w, err)
			return
		}
		writeErr(w, 403, "exchange_denied", err.Error())
		return
	}
	// Per-destination ceiling (v0.4b): the exchange already
	// enforced agent + grant limits; the destination limit is
	// checked here, before any upstream traffic.
	if err := s.Broker.DestinationRateLimit(grant, body.Audience); err != nil {
		if writeRateLimitErr(w, err) {
			return
		}
		writeErr(w, 403, "exchange_denied", err.Error())
		return
	}
	var status int
	var respBody []byte
	if ex.DPoPProof != "" {
		// v0.4b: the broker bound this token to the downstream
		// call with a DPoP proof — the gateway verifies the proof
		// before injecting the token. A stolen bearer token alone
		// does not replay. The issuer's public half is the
		// verifier here (Verify only needs the public key).
		status, respBody, err = gateway.CallCheckedWithProof(r.Context(), s.Obs, http.DefaultClient, body.Method, body.URL, body.Audience, ex.AccessToken, body.Placeholder, ex.DPoPProof, s.Broker.ProofIssuer)
		if err != nil {
			s.DB.AuditAppend(&store.AuditEvent{ID: NewID("evt"), Timestamp: time.Now(), TenantID: grant.TenantID, Actor: body.AgentID, GrantID: grant.ID, Action: "gateway_call", Tool: body.Tool, Destination: body.Audience, Decision: "deny", Detail: "proof verification failed: " + err.Error()})
			writeErr(w, 403, "proof_verification_failed", err.Error())
			return
		}
	} else {
		status, respBody, err = gateway.CallCheckedContext(r.Context(), s.Obs, http.DefaultClient, body.Method, body.URL, body.Audience, ex.AccessToken, body.Placeholder)
	}
	if err != nil {
		writeErr(w, 502, "upstream_failed", err.Error())
		return
	}
	expiry := time.Now().Add(time.Duration(ex.ExpiresIn) * time.Second)
	s.DB.AuditAppend(&store.AuditEvent{ID: NewID("evt"), Timestamp: time.Now(), TenantID: grant.TenantID, Actor: body.AgentID, GrantID: grant.ID, PermissionSet: grant.PermissionSet, Action: "gateway_call", Tool: body.Tool, Destination: body.Audience, Arguments: store.RedactArguments(body.Arguments), TokenExpiresAt: &expiry, Decision: "allow", Detail: fmt.Sprintf("upstream %d, token redacted to placeholder", status)})
	writeJSON(w, 200, map[string]any{"status": status, "body": string(respBody), "demo": ex.Demo})
}

func (s *Server) policiesFor(tenantID string) []*store.Policy {
	return s.DB.ListPolicies(tenantID)
}

func (s *Server) pdp() policy.PDP {
	if s.PDP != nil {
		return s.PDP
	}
	return policy.BuiltinPDP{}
}

// Attest attests an agent workload (admin/secops only). It returns
// the attestation without SVID raw material. With no attestor
// configured it returns 501 — it never invents an attestation.
func (s *Server) Attest(w http.ResponseWriter, r *http.Request) {
	u := s.requireRole(w, r, store.RoleTenantAdmin, store.RoleSecOps)
	if u == nil {
		return
	}
	if s.Attestor == nil {
		writeErr(w, 501, "attestor_not_configured", "no attestor configured (AIP_ATTESTOR=local|spire, see docs/attestation.md)")
		return
	}
	var body struct {
		AgentID string `json:"agent_id"`
	}
	if err := s.decode(r, &body); err != nil || body.AgentID == "" {
		writeErr(w, 400, "bad_request", "agent_id required")
		return
	}
	agent, ok := s.DB.Agent(body.AgentID)
	if !ok {
		writeErr(w, 404, "agent_not_found", "no such agent")
		return
	}
	at, err := s.Attestor.Attest(r.Context(), attest.AttestRequest{SPIFFEID: agent.SPIFFEID})
	if err != nil {
		writeErr(w, 502, "attestation_failed", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"agent_id": agent.ID, "spiffe_id": at.SPIFFEID, "attestor": at.Attestor,
		"svid_type": at.SVID.Type, "svid_expires_at": at.SVID.ExpiresAt,
		"evidence": at.Evidence, "attested_at": at.AttestedAt,
	})
}

// --- generic CRUD helpers ---

func (s *Server) listTenants(w http.ResponseWriter, r *http.Request) {
	u := s.requireAuth(w, r)
	if u == nil {
		return
	}
	var out []*store.Tenant
	for _, t := range s.DB.ListTenants() {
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
		Name               string `json:"name"`
		Slug               string `json:"slug"`
		MaxDelegationDepth int    `json:"max_delegation_depth,omitempty"`
	}
	if err := s.decode(r, &body); err != nil || body.Name == "" {
		writeErr(w, 400, "bad_request", "name required")
		return
	}
	t := &store.Tenant{ID: NewID("tnt"), Name: body.Name, Slug: body.Slug, CreatedAt: time.Now(),
		MaxDelegationDepth: clampDepth(body.MaxDelegationDepth)}
	if err := s.DB.PutTenant(t); err != nil {
		writeErr(w, 500, "store_failed", err.Error())
		return
	}
	s.audit(u, t.ID, "tenant_create", "allow", t.Name)
	writeJSON(w, 201, t)
}

// updateTenant sets a tenant's delegation depth limit (spec §6, v0.4e).
// Tenant Admin / SecOps only; the caller must belong to the tenant.
func (s *Server) updateTenant(w http.ResponseWriter, r *http.Request) {
	u := s.requireRole(w, r, store.RoleTenantAdmin, store.RoleSecOps)
	if u == nil {
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/v1/tenants/")
	if id == "" || strings.Contains(id, "/") {
		writeErr(w, 400, "bad_request", "tenant id required")
		return
	}
	t, ok := s.DB.Tenant(id)
	if !ok || t.ID != u.TenantID && u.Role != store.RoleSecOps {
		writeErr(w, 404, "not_found", "tenant not found")
		return
	}
	var body struct {
		MaxDelegationDepth int `json:"max_delegation_depth"`
	}
	if err := s.decode(r, &body); err != nil {
		writeErr(w, 400, "bad_request", "invalid body")
		return
	}
	t.MaxDelegationDepth = clampDepth(body.MaxDelegationDepth)
	if err := s.DB.PutTenant(t); err != nil {
		writeErr(w, 500, "store_failed", err.Error())
		return
	}
	s.audit(u, t.ID, "tenant_update", "allow", fmt.Sprintf("max_delegation_depth=%d", t.MaxDelegationDepth))
	writeJSON(w, 200, t)
}

// clampDepth normalises a requested delegation depth: 0 = spec
// default (stored as 0), otherwise clamped to [1, 10].
func clampDepth(d int) int {
	if d == 0 {
		return 0
	}
	if d < 1 {
		return 1
	}
	if d > 10 {
		return 10
	}
	return d
}

func (s *Server) listGeneric(w http.ResponseWriter, r *http.Request, kind string) {
	u := s.requireAuth(w, r)
	if u == nil {
		return
	}
	switch kind {
	case "teams":
		writeJSON(w, 200, map[string]any{"teams": s.DB.ListTeams(u.TenantID)})
	case "agents":
		writeJSON(w, 200, map[string]any{"agents": s.DB.ListAgents(u.TenantID)})
	case "grants":
		var out []*store.Grant
		for _, g := range s.DB.ListGrants(u.TenantID) {
			if u.Role != store.RoleUser || g.UserID == u.ID {
				out = append(out, g)
			}
		}
		writeJSON(w, 200, map[string]any{"grants": out})
	case "connections":
		var out []map[string]any
		for _, c := range s.DB.ListConnections(u.TenantID) {
			if u.Role != store.RoleUser || c.UserID == u.ID {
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
	if err := s.DB.PutGrant(g); err != nil {
		writeErr(w, 500, "store_failed", err.Error())
		return
	}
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
	// Team-scoped encryption (v0.4e): the refresh token is sealed
	// under the user's team DEK, so only that team's key opens it.
	enc, err := s.Vault.EncryptRefreshFor(u.TenantID, u.TeamID, body.RefreshToken)
	if err != nil {
		writeErr(w, 500, "vault_failed", err.Error())
		return
	}
	c := &store.Connection{ID: NewID("con"), TenantID: u.TenantID, UserID: u.ID, Provider: body.Provider,
		EncryptedRefresh: enc, KeyID: s.Vault.DEKKeyID(u.TenantID, u.TeamID), Scopes: body.Scopes, CreatedAt: time.Now()}
	if err := s.DB.PutConnection(c); err != nil {
		writeErr(w, 500, "store_failed", err.Error())
		return
	}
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
	if err := s.DB.PutTeam(t); err != nil {
		writeErr(w, 500, "store_failed", err.Error())
		return
	}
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
	if err := s.DB.PutPolicy(&p); err != nil {
		writeErr(w, 500, "store_failed", err.Error())
		return
	}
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
	if err := s.DB.PutSession(&store.Session{ID: sid, TenantID: u.TenantID, UserID: u.ID, CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		writeErr(w, 500, "store_failed", err.Error())
		return
	}
	ctx, span := s.Obs.Start(r.Context(), "api", "sandbox.create",
		observability.Adapter(a.Name()), observability.Session(sid), observability.Tenant(u.TenantID))
	runtimeID, err := a.Create(sid, u.TenantID, body.Image)
	if err != nil {
		s.Obs.RecordError(ctx, span, "api", "sandbox_create", err)
		s.Obs.RecordAdapter(ctx, a.Name(), "create", "error")
		span.End()
		writeErr(w, 502, "adapter_failed", err.Error())
		return
	}
	s.Obs.RecordAdapter(ctx, a.Name(), "create", "allow")
	span.End()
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
	ctx, span := s.Obs.Start(r.Context(), "api", "sandbox.destroy",
		observability.Adapter(a.Name()), observability.Session(sid))
	if err := a.Destroy(sid); err != nil {
		s.Obs.RecordError(ctx, span, "api", "sandbox_destroy", err)
		s.Obs.RecordAdapter(ctx, a.Name(), "destroy", "error")
		span.End()
		writeErr(w, 502, "adapter_failed", err.Error())
		return
	}
	s.Obs.RecordAdapter(ctx, a.Name(), "destroy", "allow")
	span.End()
	if sess, ok := s.DB.Session(sid); ok {
		sess.Revoked = true
		_ = s.DB.PutSession(sess)
	}
	writeJSON(w, 200, map[string]any{"ok": true, "session_id": sid})
}

// Routes registers all routes on mux. Callers should serve the mux
// through s.Obs.Middleware(mux) so every request is traced.
func (s *Server) Routes(mux *http.ServeMux) {
	mux.HandleFunc("/healthz", s.Health)
	mux.HandleFunc("/v1/local/status", s.LocalStatus)
	mux.HandleFunc("/v1/adapters", s.ListAdapters)
	mux.HandleFunc("/auth/dev-login", s.DevLogin)
	mux.HandleFunc("/auth/login", s.OIDCLogin)
	mux.HandleFunc("/auth/callback", s.OIDCCallback)
	mux.HandleFunc("/auth/connect", s.OAuthConnect)
	mux.HandleFunc("/auth/oauth/callback", s.OAuthCallback)
	mux.HandleFunc("/auth/logout", s.Logout)
	mux.HandleFunc("/v1/me", s.Me)
	mux.HandleFunc("/scim/v2/ServiceProviderConfig", s.SCIMServiceProviderConfig)
	mux.HandleFunc("/scim/v2/Users", s.SCIMUsers)
	mux.HandleFunc("/scim/v2/Users/", s.SCIMUserByID)
	mux.HandleFunc("/scim/v2/Groups", s.SCIMGroups)
	mux.HandleFunc("/v1/audit/sync", s.ReceiveAuditSync)
	mux.HandleFunc("/v1/audit/sync-now", s.SyncAuditNow)
	mux.HandleFunc("/v1/audit/sync/status", s.AuditSyncStatus)
	mux.HandleFunc("/v1/audit/verify", s.AuditVerify)
	mux.HandleFunc("/v1/audit/prune", s.AuditPrune)
	mux.HandleFunc("/v1/audit/export-now", s.AuditExportNow)
	mux.HandleFunc("/v1/signals/receive", s.ReceiveSignal)
	mux.HandleFunc("/v1/signals/latency", s.SignalLatency)
	mux.HandleFunc("/v1/signals", s.ListSignals)

	mux.HandleFunc("/v1/exchange", s.Exchange)
	mux.HandleFunc("/v1/mint", s.Mint)
	mux.HandleFunc("/v1/revoke", s.Revoke)
	mux.HandleFunc("/v1/rate-limits", s.rateLimitStatus)
	mux.HandleFunc("/v1/tokens/exception", s.mintExceptionToken)
	mux.HandleFunc("/v1/tokens/exceptions", s.listTokenExceptions)
	mux.HandleFunc("/v1/tokens/exceptions/", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/revoke"):
			s.revokeTokenException(w, r)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/verify-proof"):
			s.verifyExceptionProof(w, r)
		default:
			writeErr(w, 405, "method_not_allowed", "use POST /revoke or POST /verify-proof")
		}
	})
	mux.HandleFunc("/v1/approvals", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			s.createApproval(w, r)
		} else {
			s.listApprovals(w, r)
		}
	})
	mux.HandleFunc("/v1/approvals/", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && !strings.HasSuffix(r.URL.Path, "/approve") && !strings.HasSuffix(r.URL.Path, "/deny"):
			s.getApproval(w, r)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/approve"):
			s.decideApproval(w, r, true)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/deny"):
			s.decideApproval(w, r, false)
		default:
			writeErr(w, 405, "method_not_allowed", "use GET, POST /approve or POST /deny")
		}
	})
	mux.HandleFunc("/v1/gateway/call", s.GatewayCall)
	mux.HandleFunc("/v1/attest", s.Attest)
	mux.HandleFunc("/v1/secrets/rotate", s.RotateSecret)
	mux.HandleFunc("/v1/secrets/revoke-all", s.RevokeAllSecrets)
	mux.HandleFunc("/v1/keys/rotate", s.rotateKeys)
	mux.HandleFunc("/v1/keys/shred", s.shredKeys)
	mux.HandleFunc("/v1/tenants/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			s.updateTenant(w, r)
		} else {
			writeErr(w, 405, "method_not_allowed", "use PUT to update a tenant")
		}
	})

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
