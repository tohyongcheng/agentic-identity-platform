package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/broker"
	"github.com/tohyongcheng/agentic-identity-platform/internal/gateway"
	"github.com/tohyongcheng/agentic-identity-platform/internal/policy"
	"github.com/tohyongcheng/agentic-identity-platform/internal/registry"
	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
)

// toolCallRequest is the single internal shape for a tool execution,
// whatever protocol carried it in: POST /v1/gateway/call, MCP
// tools/call, or A2A message/send. All three decode into this and
// call executeToolCall — there is no second execution path, so a
// protocol choice can never bypass a check.
type toolCallRequest struct {
	GrantID     string
	AgentID     string
	SessionID   string
	Audience    string
	Method      string
	URL         string
	Tool        string
	Placeholder string
	ApprovalID  string
	Arguments   map[string]any
	// Description + InputSchema are what the caller acted on. For a
	// registered tool they are verified against the registry hash
	// (see below); for an unregistered tool they are ignored.
	Description string
	InputSchema map[string]any
}

type toolCallOutcome struct {
	Status int
	Body   string
	Demo   bool
	// StepUp is non-nil when the PDP stepped the call up: the caller
	// must get the approval decided, then retry with ApprovalID.
	StepUp *broker.StepUpError
}

type toolCallError struct {
	Status int
	Code   string
	Msg    string
	// RetryAfter, when > 0, is sent as a Retry-After header (seconds).
	// Set for rate-limit (429) errors (v0.4b).
	RetryAfter int
}

func (e *toolCallError) Error() string { return e.Code + ": " + e.Msg }

func deny(status int, code, msg string) *toolCallError {
	return &toolCallError{Status: status, Code: code, Msg: msg}
}

// executeToolCall is the one execution path for every tool call:
//
//  1. Registry hash verification — if the tool is registered in the
//     grant's tenant, the caller's description + schema must match
//     the registered hash (a tampered description is refused, a
//     missing one is refused, a revoked tool is refused). An
//     unregistered tool keeps the legacy behaviour: the policy
//     allow-list is still the gate.
//  2. PDP per-call decision (fail closed) — skipped only when the
//     call resumes an approved step-up, whose binding the broker
//     validates instead.
//  3. Broker exchange — mints the short-lived, audience-bound token.
//  4. Destination-bound gateway call — the token is injected only
//     for the granted audience, and redacted from the response.
//  5. Audit — allow and deny both recorded.
//
// It never returns a credential: the token is injected by the
// gateway and redacted from the response body.
// rateLimitErr maps a broker RateLimitError to a 429 toolCallError
// with Retry-After (v0.4b). Returns nil when err is not a rate-limit error.
func rateLimitErr(err error) *toolCallError {
	var rl *broker.RateLimitError
	if !errors.As(err, &rl) {
		return nil
	}
	secs := int(rl.RetryAfter.Seconds()) + 1
	if secs < 1 {
		secs = 1
	}
	return &toolCallError{Status: 429, Code: "rate_limit_exceeded", Msg: rl.Error(), RetryAfter: secs}
}

func (s *Server) executeToolCall(ctx context.Context, req toolCallRequest) (*toolCallOutcome, *toolCallError) {
	if req.Method == "" {
		req.Method = "GET"
	}
	if req.Placeholder == "" {
		req.Placeholder = "oa_cred_demo_xxx"
	}
	grant, ok := s.DB.Grant(req.GrantID)
	if !ok {
		return nil, deny(403, "grant_not_found", "grant not found")
	}
	// 1. Registry hash verification for registered tools.
	if s.Registry != nil {
		if _, registered := s.Registry.ByName(grant.TenantID, req.Tool); registered {
			switch err := s.Registry.Verify(grant.TenantID, req.Tool, req.Description, req.InputSchema); err {
			case nil:
			case registry.ErrDescriptionMismatch:
				s.DB.AuditAppend(&store.AuditEvent{ID: NewID("evt"), Timestamp: time.Now(), TenantID: grant.TenantID, Actor: req.AgentID, GrantID: grant.ID, Action: "gateway_call", Tool: req.Tool, Destination: req.Audience, Decision: "deny", Detail: "tool description hash mismatch"})
				return nil, deny(403, "description_mismatch", "tool description does not match the registered description — the tool may have been tampered with")
			case registry.ErrToolRevoked:
				return nil, deny(403, "tool_revoked", "tool is revoked")
			case registry.ErrDescriptionRequired:
				return nil, deny(403, "description_required", "a registered tool must be called with the description it was registered with")
			default:
				return nil, deny(403, "registry_denied", err.Error())
			}
		}
	}
	exchangeReq := broker.ExchangeRequest{AgentID: req.AgentID, SessionID: req.SessionID, GrantID: req.GrantID, Audience: req.Audience, Tool: req.Tool, Arguments: req.Arguments, ApprovalID: req.ApprovalID,
		// v0.4b: describe the downstream call so the broker can
		// mint a DPoP proof bound to it.
		DownstreamMethod: req.Method, DownstreamURL: req.URL}
	// 2. PDP decision (fail closed), unless resuming an approval.
	if req.ApprovalID == "" {
		// v1.0: team-scoped policies apply only to the agent's team;
		// the PDP narrows conjunctively, never widens.
		teamID := ""
		if a, ok := s.DB.Agent(grant.AgentID); ok {
			teamID = a.TeamID
		}
		dec := s.pdp().Evaluate(s.policiesFor(grant.TenantID), policy.Request{AgentID: req.AgentID, SessionID: req.SessionID, TenantID: grant.TenantID, TeamID: teamID, GrantID: grant.ID, Tool: req.Tool, Destination: req.Audience})
		if dec.Decision == policy.StepUp {
			// Delegate to Exchange: it creates the pending approval
			// and returns a StepUpError carrying its ID.
			_, err := s.Broker.Exchange(exchangeReq)
			var stepUp *broker.StepUpError
			if errors.As(err, &stepUp) {
				return &toolCallOutcome{StepUp: stepUp}, nil
			}
			return nil, deny(403, "policy_denied", dec.Reason)
		}
		if dec.Decision != policy.Allow {
			s.DB.AuditAppend(&store.AuditEvent{ID: NewID("evt"), Timestamp: time.Now(), TenantID: grant.TenantID, Actor: req.AgentID, GrantID: grant.ID, PermissionSet: grant.PermissionSet, Action: "gateway_call", Tool: req.Tool, Destination: req.Audience, Arguments: store.RedactArguments(req.Arguments), Decision: "deny", Detail: dec.Reason})
			return nil, deny(403, "policy_denied", dec.Reason)
		}
	}
	// 3. Broker exchange.
	ex, err := s.Broker.Exchange(exchangeReq)
	if err != nil {
		var stepUp *broker.StepUpError
		if errors.As(err, &stepUp) {
			return &toolCallOutcome{StepUp: stepUp}, nil
		}
		if rlErr := rateLimitErr(err); rlErr != nil {
			return nil, rlErr
		}
		return nil, deny(403, "exchange_denied", err.Error())
	}
	// Per-destination ceiling (v0.4b): the exchange already
	// enforced agent + grant limits; the destination limit is
	// checked here, before any upstream traffic.
	if err := s.Broker.DestinationRateLimit(grant, req.Audience); err != nil {
		if rlErr := rateLimitErr(err); rlErr != nil {
			return nil, rlErr
		}
		return nil, deny(403, "exchange_denied", err.Error())
	}
	// 4. Destination-bound gateway call.
	var status int
	var respBody []byte
	if ex.DPoPProof != "" {
		// v0.4b: the broker bound this token to the downstream
		// call with a DPoP proof — the gateway verifies the proof
		// before injecting the token. A stolen bearer token alone
		// does not replay. The issuer's public half is the
		// verifier here (Verify only needs the public key).
		status, respBody, err = gateway.CallCheckedWithProof(ctx, s.Obs, http.DefaultClient, req.Method, req.URL, req.Audience, ex.AccessToken, req.Placeholder, ex.DPoPProof, s.Broker.ProofIssuer)
		if err != nil {
			s.DB.AuditAppend(&store.AuditEvent{ID: NewID("evt"), Timestamp: time.Now(), TenantID: grant.TenantID, Actor: req.AgentID, GrantID: grant.ID, Action: "gateway_call", Tool: req.Tool, Destination: req.Audience, Decision: "deny", Detail: "proof verification failed: " + err.Error()})
			return nil, deny(403, "proof_verification_failed", err.Error())
		}
	} else {
		status, respBody, err = gateway.CallCheckedContext(ctx, s.Obs, http.DefaultClient, req.Method, req.URL, req.Audience, ex.AccessToken, req.Placeholder)
	}
	if err != nil {
		return nil, deny(502, "upstream_failed", err.Error())
	}
	// 5. Audit.
	expiry := time.Now().Add(time.Duration(ex.ExpiresIn) * time.Second)
	s.DB.AuditAppend(&store.AuditEvent{ID: NewID("evt"), Timestamp: time.Now(), TenantID: grant.TenantID, Actor: req.AgentID, GrantID: grant.ID, PermissionSet: grant.PermissionSet, Action: "gateway_call", Tool: req.Tool, Destination: req.Audience, Arguments: store.RedactArguments(req.Arguments), TokenExpiresAt: &expiry, Decision: "allow", Detail: fmt.Sprintf("upstream %d, token redacted to placeholder", status)})
	return &toolCallOutcome{Status: status, Body: string(respBody), Demo: ex.Demo}, nil
}

// writeToolCallOutcome renders an executeToolCall result as the
// REST gateway response (200 with the redacted body, or 202 when a
// step-up approval was created).
func (s *Server) writeToolCallOutcome(w http.ResponseWriter, out *toolCallOutcome, callErr *toolCallError) {
	if callErr != nil {
		if callErr.RetryAfter > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(callErr.RetryAfter))
		}
		writeErr(w, callErr.Status, callErr.Code, callErr.Msg)
		return
	}
	if out.StepUp != nil {
		writeJSON(w, 202, map[string]any{
			"step_up_required": true, "approval_id": out.StepUp.ApprovalID,
			"reason": out.StepUp.Reason,
		})
		return
	}
	writeJSON(w, 200, map[string]any{"status": out.Status, "body": out.Body, "demo": out.Demo})
}
