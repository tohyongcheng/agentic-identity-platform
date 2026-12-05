// Rate limits, proof tokens and exception tokens (v0.4b,
// spec §5, §10, §22).
//
// POST /v1/tokens/exception — mint a documented exception token
//
//	for a CLI/SDK that cannot work through the gateway proxy.
//	5–15 min TTL, scopes narrowed to a subset of the grant, written
//	justification, review date; DPoP-bound when a public key is
//	supplied. The token value is returned once and never stored.
//
// GET /v1/tokens/exceptions?agent_id= — the agent registry view:
//
//	every live (and revoked) exception for an agent, tenant-scoped.
//
// POST /v1/tokens/exceptions/{id}/revoke — revoke one exception.
// POST /v1/tokens/exceptions/{id}/verify-proof — verify a DPoP
//
//	proof presented with an exception token, using the public key
//	recorded at mint time.
//
// GET /v1/rate-limits?agent_id=&grant_id=&destination= —
//
//	remaining tokens per scope (admin/secops only).
package api

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/broker"
	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
)

// canMintException reports whether u may mint an exception token
// for this agent: same tenant, and tenant admin / secops, or the
// agent's owner.
func canMintException(u *store.User, agent *store.Agent) bool {
	if u == nil || agent == nil || u.TenantID != agent.TenantID {
		return false
	}
	switch u.Role {
	case store.RoleTenantAdmin, store.RoleSecOps:
		return true
	default:
		return agent.OwnerUserID == u.ID
	}
}

func (s *Server) mintExceptionToken(w http.ResponseWriter, r *http.Request) {
	u := s.requireAuth(w, r)
	if u == nil {
		return
	}
	var body struct {
		AgentID       string   `json:"agent_id"`
		SessionID     string   `json:"session_id"`
		GrantID       string   `json:"grant_id"`
		Audience      string   `json:"audience"`
		Scopes        []string `json:"scopes"`
		Justification string   `json:"justification"`
		ReviewBy      string   `json:"review_by,omitempty"` // RFC 3339, default 30 days
		TTLSeconds    int      `json:"ttl_seconds,omitempty"`
		PublicKeyX    string   `json:"public_key_x,omitempty"`
	}
	if err := s.decode(r, &body); err != nil || body.AgentID == "" || body.GrantID == "" || body.Audience == "" {
		writeErr(w, 400, "bad_request", "agent_id, grant_id and audience required")
		return
	}
	agent, ok := s.DB.Agent(body.AgentID)
	if !ok || !canMintException(u, agent) {
		writeErr(w, 403, "forbidden", "agent not found or not permitted")
		return
	}
	var reviewBy time.Time
	if body.ReviewBy != "" {
		var err error
		reviewBy, err = time.Parse(time.RFC3339, body.ReviewBy)
		if err != nil {
			writeErr(w, 400, "bad_request", "review_by must be RFC 3339")
			return
		}
	}
	res, err := s.Broker.MintExceptionToken(broker.ExceptionTokenRequest{
		TenantID: u.TenantID, AgentID: body.AgentID, SessionID: body.SessionID,
		GrantID: body.GrantID, Audience: body.Audience, Scopes: body.Scopes,
		Justification: body.Justification, ReviewBy: reviewBy,
		TTLSeconds: body.TTLSeconds, PublicKeyX: body.PublicKeyX, CreatedBy: u.Email,
	})
	if err != nil {
		writeErr(w, 400, "exception_denied", err.Error())
		return
	}
	// The token is returned once. The record never carries it.
	writeJSON(w, 200, map[string]any{
		"exception_id": res.Exception.ID, "token": res.Token,
		"token_type": "Bearer", "expires_at": res.Exception.ExpiresAt,
		"dpop_bound": res.DPoPBound,
		"note":       "token shown once; it is not stored. If DPoP-bound, sign proofs with the matching private key.",
	})
}

func (s *Server) listTokenExceptions(w http.ResponseWriter, r *http.Request) {
	u := s.requireAuth(w, r)
	if u == nil {
		return
	}
	agentID := r.URL.Query().Get("agent_id")
	var out []*store.TokenException
	for _, e := range s.DB.ListTokenExceptions(u.TenantID) {
		if agentID != "" && e.AgentID != agentID {
			continue
		}
		// Agent owners see only their own agents' exceptions;
		// admins/secops/auditors see the tenant's.
		if u.Role == store.RoleAgentOwner || u.Role == store.RoleUser {
			a, ok := s.DB.Agent(e.AgentID)
			if !ok || a.OwnerUserID != u.ID {
				continue
			}
		}
		out = append(out, e)
	}
	if out == nil {
		out = []*store.TokenException{}
	}
	writeJSON(w, 200, map[string]any{"exceptions": out})
}

func (s *Server) revokeTokenException(w http.ResponseWriter, r *http.Request) {
	u := s.requireRole(w, r, store.RoleTenantAdmin, store.RoleSecOps)
	if u == nil {
		return
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) < 4 {
		writeErr(w, 400, "bad_request", "exception id required")
		return
	}
	id := parts[3]
	exc, ok := s.DB.TokenException(id)
	if !ok || exc.TenantID != u.TenantID {
		writeErr(w, 404, "not_found", "exception not found")
		return
	}
	if exc.Revoked {
		writeJSON(w, 200, map[string]any{"revoked": false, "note": "already revoked"})
		return
	}
	exc.Revoked = true
	if err := s.DB.PutTokenException(exc); err != nil {
		writeErr(w, 500, "revoke_failed", err.Error())
		return
	}
	s.audit(u, u.TenantID, "token_exception_revoke", "allow", "exception "+id+" revoked by "+u.Email)
	writeJSON(w, 200, map[string]any{"revoked": true})
}

func (s *Server) verifyExceptionProof(w http.ResponseWriter, r *http.Request) {
	if !s.gatewayAuthStrict(w, r) {
		return
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) < 4 {
		writeErr(w, 400, "bad_request", "exception id required")
		return
	}
	id := parts[3]
	var body struct {
		ProofToken string `json:"proof_token"`
		Method     string `json:"method"`
		URL        string `json:"url"`
	}
	if err := s.decode(r, &body); err != nil || body.ProofToken == "" || body.Method == "" || body.URL == "" {
		writeErr(w, 400, "bad_request", "proof_token, method and url required")
		return
	}
	if err := s.Broker.VerifyExceptionProof(id, body.ProofToken, body.Method, body.URL); err != nil {
		writeErr(w, 403, "proof_verification_failed", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"verified": true, "exception_id": id})
}

func (s *Server) rateLimitStatus(w http.ResponseWriter, r *http.Request) {
	u := s.requireRole(w, r, store.RoleTenantAdmin, store.RoleSecOps)
	if u == nil {
		return
	}
	q := r.URL.Query()
	remaining := s.Broker.RateLimitRemaining(u.TenantID, q.Get("agent_id"), q.Get("grant_id"), q.Get("destination"))
	if remaining == nil {
		remaining = map[string]float64{}
	}
	writeJSON(w, 200, map[string]any{
		"tenant_id": u.TenantID,
		"remaining": remaining,
		"note":      "remaining tokens per scope; -1 means unlimited. Defaults: agent 60/min, grant 30/min, destination 20/min; policies can only narrow them.",
	})
}

// writeRateLimitErr maps a broker RateLimitError to 429 with
// Retry-After. Shared by Exchange and GatewayCall.
func writeRateLimitErr(w http.ResponseWriter, err error) bool {
	var rl *broker.RateLimitError
	if !errors.As(err, &rl) {
		return false
	}
	secs := int(rl.RetryAfter.Seconds()) + 1
	if secs < 1 {
		secs = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	writeErr(w, http.StatusTooManyRequests, "rate_limit_exceeded", rl.Error())
	return true
}
