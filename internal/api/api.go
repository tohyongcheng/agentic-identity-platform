// Package api implements the versioned REST API, the web UI handlers and
// the gateway proxy endpoint. All state goes through store.DB; all
// credential minting goes through broker.Broker; all call decisions go
// through policy.Evaluate via the broker.
package api

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/adapters"
	"github.com/tohyongcheng/agentic-identity-platform/internal/attest"
	"github.com/tohyongcheng/agentic-identity-platform/internal/auditsync"
	"github.com/tohyongcheng/agentic-identity-platform/internal/auth"
	"github.com/tohyongcheng/agentic-identity-platform/internal/broker"
	"github.com/tohyongcheng/agentic-identity-platform/internal/idempotency"
	"github.com/tohyongcheng/agentic-identity-platform/internal/idpcaep"
	"github.com/tohyongcheng/agentic-identity-platform/internal/oauthproviders"
	"github.com/tohyongcheng/agentic-identity-platform/internal/observability"
	"github.com/tohyongcheng/agentic-identity-platform/internal/policy"
	"github.com/tohyongcheng/agentic-identity-platform/internal/registry"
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
	// AttestPeerToken is the bearer token accepted by
	// POST /v1/attest/remote (v1.3 cross-host attestation). Empty
	// means peer attestation is disabled: the endpoint answers
	// 501. Rotate it like any shared secret; it is never logged.
	AttestPeerToken string
	// Signals is the SSF/CAEP hub (v0.4d); nil means no signalling.
	Signals *signals.Hub
	// SSFSecret is the shared HMAC secret for signing/verifying
	// SSF SETs. Empty means the receiver refuses all signals.
	SSFSecret []byte
	// IdPCAEP maps IdP name ("entra" | "okta" | "google") to its
	// CAEP/RISC SET verifier (v1.2). A provider with no entry
	// refuses all signals at POST /v1/signals/idp/{provider}.
	IdPCAEP map[string]*idpcaep.Verifier
	// Obs is the observability provider (nil = no-op).
	Obs *observability.Provider
	// Registry is the tool/agent registry (v0.5b). Nil means no
	// tools are registered and gateway calls keep legacy behaviour.
	Registry *registry.Registry
	// Idempotency is the Idempotency-Key replay store for the
	// minting endpoints (v1.0). Nil is lazily replaced by a new
	// in-memory store; cmd/server wires the Postgres-backed store
	// when DATABASE_URL is set (v1.2, shared across replicas).
	Idempotency idempotency.Store
	idemOnce    sync.Once
}

func (s *Server) idemStore() idempotency.Store {
	s.idemOnce.Do(func() {
		if s.Idempotency == nil {
			s.Idempotency = idempotency.New()
		}
	})
	return s.Idempotency
}

// idemReplay writes a stored response and returns true when the
// request carries an Idempotency-Key whose response was already
// minted. Only successful (200) responses are ever stored.
func (s *Server) idemReplay(w http.ResponseWriter, r *http.Request, endpoint, tenantID string) (string, bool) {
	key := r.Header.Get("Idempotency-Key")
	if key == "" || tenantID == "" {
		return "", false
	}
	if status, body, ok := s.idemStore().Get(idempotency.Key(endpoint, tenantID, key)); ok {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Idempotency-Replayed", "true")
		w.WriteHeader(status)
		_, _ = w.Write(body)
		return key, true
	}
	return key, false
}

// idemRecord stores a successful response under the client's key.
// body must be the exact bytes written to the client (see
// writeJSONRaw) so a replay is byte-identical.
func (s *Server) idemRecord(r *http.Request, endpoint, tenantID, clientKey string, status int, body []byte) {
	if clientKey == "" || tenantID == "" {
		return
	}
	s.idemStore().Put(idempotency.Key(endpoint, tenantID, clientKey), status, body)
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

// writeJSONRaw writes pre-marshalled JSON bytes exactly as given.
// Handlers that record idempotency responses marshal once (with the
// trailing newline writeJSON's encoder would add), store those exact
// bytes and write them, so a replay is byte-identical to the first
// response.
func writeJSONRaw(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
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
	// Idempotency-Key (v1.0): replay a stored 200 instead of
	// minting a second token. The tenant comes from the grant, so
	// a key can never replay across tenants.
	tenantID := ""
	if g, ok := s.DB.Grant(req.GrantID); ok {
		tenantID = g.TenantID
	}
	clientKey, replayed := s.idemReplay(w, r, "/v1/exchange", tenantID)
	if replayed {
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
	body, err := json.Marshal(res)
	if err != nil {
		writeErr(w, 500, "mint_failed", err.Error())
		return
	}
	body = append(body, '\n')
	s.idemRecord(r, "/v1/exchange", tenantID, clientKey, 200, body)
	writeJSONRaw(w, 200, body)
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
	// Idempotency-Key (v1.0): a retry with the same key returns the
	// original lease instead of minting a second live secret.
	clientKey, replayed := s.idemReplay(w, r, "/v1/mint", body.TenantID)
	if replayed {
		return
	}
	lease, err := s.Broker.MintLease(body.TenantID, body.AgentID, body.Kind, time.Duration(body.TTLSeconds)*time.Second)
	if err != nil {
		writeErr(w, 500, "mint_failed", err.Error())
		return
	}
	resp := map[string]any{"lease_id": lease.ID, "kind": lease.Kind, "expires_at": lease.ExpiresAt, "value": lease.Value, "note": "value is shown once; it is not persisted"}
	respBody, err := json.Marshal(resp)
	if err != nil {
		writeErr(w, 500, "mint_failed", err.Error())
		return
	}
	respBody = append(respBody, '\n')
	s.idemRecord(r, "/v1/mint", body.TenantID, clientKey, 200, respBody)
	writeJSONRaw(w, 200, respBody)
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

// GatewayCall is the REST gateway proxy. It decodes into a
// toolCallRequest and runs executeToolCall — the same path MCP and
// A2A use. Description + InputSchema are optional here for
// unregistered tools; for a registered tool they are required and
// hash-verified (see executeToolCall).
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
		ApprovalID  string         `json:"approval_id,omitempty"`
		Arguments   map[string]any `json:"arguments,omitempty"`
		Description string         `json:"description,omitempty"`
		InputSchema map[string]any `json:"input_schema,omitempty"`
	}
	if err := s.decode(r, &body); err != nil {
		writeErr(w, 400, "bad_request", err.Error())
		return
	}
	out, callErr := s.executeToolCall(r.Context(), toolCallRequest{
		GrantID: body.GrantID, AgentID: body.AgentID, SessionID: body.SessionID,
		Audience: body.Audience, Method: body.Method, URL: body.URL, Tool: body.Tool,
		Placeholder: body.Placeholder, ApprovalID: body.ApprovalID, Arguments: body.Arguments,
		Description: body.Description, InputSchema: body.InputSchema,
	})
	s.writeToolCallOutcome(w, out, callErr)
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

// AttestRemote is the peer attestation endpoint (v1.3, spec §5):
// a peer AIP server asks this server to attest a workload through
// its local attestor, because the workload runs on this host. It
// answers with the attestation only — SVID bytes never leave the
// host (Attestation.SVID.Raw is json:"-"). Auth is a bearer peer
// token (AIP_ATTEST_PEER_TOKEN); without one configured the
// endpoint answers 501, and a wrong token answers 401.
func (s *Server) AttestRemote(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, 405, "method_not_allowed", "POST only")
		return
	}
	if s.AttestPeerToken == "" {
		writeErr(w, 501, "peer_attestation_not_configured", "no AIP_ATTEST_PEER_TOKEN configured (see docs/attestation.md)")
		return
	}
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if r.Header.Get("Authorization") == "" || subtle.ConstantTimeCompare([]byte(token), []byte(s.AttestPeerToken)) != 1 {
		writeErr(w, 401, "unauthorized", "invalid peer token")
		return
	}
	if s.Attestor == nil {
		writeErr(w, 501, "attestor_not_configured", "no attestor configured (AIP_ATTESTOR=local|spire, see docs/attestation.md)")
		return
	}
	var body struct {
		SPIFFEID string `json:"spiffe_id"`
	}
	if err := s.decode(r, &body); err != nil || body.SPIFFEID == "" {
		writeErr(w, 400, "bad_request", "spiffe_id required")
		return
	}
	at, err := s.Attestor.Attest(r.Context(), attest.AttestRequest{SPIFFEID: body.SPIFFEID})
	if err != nil {
		writeErr(w, 502, "attestation_failed", err.Error())
		return
	}
	// Defence in depth: never hand credential material to a peer,
	// even if a future attestor fills Raw in.
	at.SVID.Raw = nil
	writeJSON(w, 200, at)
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
	p := parsePage(r)
	page, next := paginate(out, func(t *store.Tenant) string { return t.ID }, p)
	writeJSON(w, 200, map[string]any{"tenants": page, "next_cursor": next})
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
	p := parsePage(r)
	switch kind {
	case "teams":
		page, next := paginate(s.DB.ListTeams(u.TenantID), func(t *store.Team) string { return t.ID }, p)
		writeJSON(w, 200, map[string]any{"teams": page, "next_cursor": next})
	case "agents":
		page, next := paginate(s.DB.ListAgents(u.TenantID), func(a *store.Agent) string { return a.ID }, p)
		writeJSON(w, 200, map[string]any{"agents": page, "next_cursor": next})
	case "grants":
		var out []*store.Grant
		for _, g := range s.DB.ListGrants(u.TenantID) {
			if u.Role != store.RoleUser || g.UserID == u.ID {
				out = append(out, g)
			}
		}
		page, next := paginate(out, func(g *store.Grant) string { return g.ID }, p)
		writeJSON(w, 200, map[string]any{"grants": page, "next_cursor": next})
	case "connections":
		var out []map[string]any
		for _, c := range s.DB.ListConnections(u.TenantID) {
			if u.Role != store.RoleUser || c.UserID == u.ID {
				// NEVER expose the encrypted refresh token via the list API.
				out = append(out, map[string]any{"id": c.ID, "tenant_id": c.TenantID, "user_id": c.UserID, "provider": c.Provider, "scopes": c.Scopes, "created_at": c.CreatedAt})
			}
		}
		page, next := paginate(out, func(c map[string]any) string { return c["id"].(string) }, p)
		writeJSON(w, 200, map[string]any{"connections": page, "next_cursor": next})
	case "policies":
		page, next := paginate(s.policiesFor(u.TenantID), func(pol *store.Policy) string { return pol.ID }, p)
		writeJSON(w, 200, map[string]any{"policies": page, "next_cursor": next})
	case "audit":
		// AuditList is newest-first and capped at 200 by the store;
		// pagination here pages within that window.
		page, next := paginate(s.DB.AuditList(u.TenantID, 200), func(e *store.AuditEvent) string { return e.ID }, p)
		writeJSON(w, 200, map[string]any{"audit": page, "next_cursor": next})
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

// createAgent registers a new agent in the caller's tenant.
// Tenant Admin, SecOps, Team Admin, and Agent Owners (for themselves)
// may create; other roles get 403. The agent is created in the
// caller's tenant only — there is no cross-tenant creation: a supplied
// team or owner must belong to the caller's tenant. Name is unique
// per tenant (duplicate → 409). The response is the agent record;
// agents hold no secret material, so nothing is ever redacted from it.
func (s *Server) createAgent(w http.ResponseWriter, r *http.Request) {
	u := s.requireRole(w, r, store.RoleTenantAdmin, store.RoleSecOps, store.RoleTeamAdmin, store.RoleAgentOwner)
	if u == nil {
		return
	}
	var body struct {
		Name           string `json:"name"`
		Description    string `json:"description"`
		TeamID         string `json:"team_id"`
		OwnerUserID    string `json:"owner_user_id"`
		SPIFFEID       string `json:"spiffe_id"`
		AttestEndpoint string `json:"attest_endpoint"`
	}
	if err := s.decode(r, &body); err != nil || strings.TrimSpace(body.Name) == "" {
		writeErr(w, 400, "bad_request", "name required")
		return
	}
	if body.SPIFFEID != "" {
		if err := attest.ValidateSPIFFEID(body.SPIFFEID); err != nil {
			writeErr(w, 400, "bad_request", err.Error())
			return
		}
	}
	if body.AttestEndpoint != "" {
		ep, err := url.Parse(body.AttestEndpoint)
		if err != nil || (ep.Scheme != "http" && ep.Scheme != "https") || ep.Host == "" {
			writeErr(w, 400, "bad_request", "attest_endpoint must be an http(s) URL")
			return
		}
	}
	ownerID := body.OwnerUserID
	if ownerID == "" {
		ownerID = u.ID
	}
	// An Agent Owner may only create an agent for themselves; admins
	// may name any user in the tenant as owner.
	if u.Role == store.RoleAgentOwner && ownerID != u.ID {
		writeErr(w, 403, "forbidden", "agent owners may only create agents for themselves")
		return
	}
	if ownerID != u.ID {
		owner, ok := s.DB.User(ownerID)
		if !ok || owner.TenantID != u.TenantID {
			writeErr(w, 400, "bad_request", "owner_user_id must be a user in your tenant")
			return
		}
	}
	teamID := body.TeamID
	if teamID == "" {
		teamID = u.TeamID
	} else {
		team, ok := s.DB.Team(teamID)
		if !ok || team.TenantID != u.TenantID {
			writeErr(w, 400, "bad_request", "team_id must be a team in your tenant")
			return
		}
	}
	for _, a := range s.DB.ListAgents(u.TenantID) {
		if a.Name == body.Name {
			writeErr(w, 409, "agent_exists", "an agent with this name already exists in your tenant")
			return
		}
	}
	a := &store.Agent{ID: NewID("agt"), TenantID: u.TenantID, TeamID: teamID,
		Name: strings.TrimSpace(body.Name), Description: body.Description,
		SPIFFEID: body.SPIFFEID, OwnerUserID: ownerID,
		AttestEndpoint: body.AttestEndpoint, CreatedAt: time.Now()}
	if err := s.DB.PutAgent(a); err != nil {
		writeErr(w, 500, "store_failed", err.Error())
		return
	}
	s.audit(u, u.TenantID, "agent_created", "allow", "agent="+a.ID+" name="+a.Name)
	writeJSON(w, 201, a)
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
	mux.HandleFunc("/v1/signals/idp/", s.ReceiveIdPSignal)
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
	mux.HandleFunc("/v1/attest/remote", s.AttestRemote)
	s.registerRegistryRoutes(mux)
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
	mux.HandleFunc("/v1/agents", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			s.createAgent(w, r)
		} else {
			s.listGeneric(w, r, "agents")
		}
	})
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
	// v1.0 resources (spec §13): sessions, revocations,
	// permission-sets, tools (derived views where noted).
	mux.HandleFunc("/v1/sessions", s.listSessions)
	mux.HandleFunc("/v1/sessions/", s.getSession)
	mux.HandleFunc("/v1/revocations", s.listRevocations)
	mux.HandleFunc("/v1/permission-sets", s.listPermissionSets)
	mux.HandleFunc("/v1/policy-tools", s.listPolicyTools)
	mux.HandleFunc("/v1/sandbox/create", s.sandboxCreate)
	mux.HandleFunc("/v1/sandbox/", s.sandboxDestroy)
}
