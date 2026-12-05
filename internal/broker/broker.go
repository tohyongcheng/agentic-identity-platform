// Package broker implements RFC 8693-style token exchange, machine-secret
// minting and cascading revocation (spec §6, §8). The broker is the ONLY
// component that can read a stored refresh token, and it never returns one.
package broker

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/approvals"
	"github.com/tohyongcheng/agentic-identity-platform/internal/attest"
	"github.com/tohyongcheng/agentic-identity-platform/internal/chain"
	"github.com/tohyongcheng/agentic-identity-platform/internal/observability"
	"github.com/tohyongcheng/agentic-identity-platform/internal/policy"
	"github.com/tohyongcheng/agentic-identity-platform/internal/proof"
	"github.com/tohyongcheng/agentic-identity-platform/internal/ratelimit"
	"github.com/tohyongcheng/agentic-identity-platform/internal/secrets"
	"github.com/tohyongcheng/agentic-identity-platform/internal/signals"
	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
	"github.com/tohyongcheng/agentic-identity-platform/internal/vault"
)

// Provider mints a real downstream access token from a refresh token.
// The DemoProvider is clearly labelled and used when no real provider is
// connected. Real providers (GitHub/Google/Slack) implement this interface.
type Provider interface {
	Name() string
	// Mint exchanges a refresh token for a short-lived access token.
	// Returning ("", error) means the provider is not connected/configured.
	Mint(refreshToken string, scopes []string, audience string) (accessToken string, expiresIn int, err error)
}

type DemoProvider struct{}

func (DemoProvider) Name() string { return "demo" }
func (DemoProvider) Mint(_ string, _ []string, audience string) (string, int, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", 0, err
	}
	// DEMO token: clearly namespaced, never a real provider token.
	return "demo_at_" + audience + "_" + hex.EncodeToString(b), 300, nil
}

type Broker struct {
	DB        store.Store
	Vault     *vault.Vault
	Providers map[string]Provider
	Policies  func(tenantID string) []*store.Policy
	Now       func() time.Time
	// Secrets is the pluggable secret-provider registry (free/open
	// source backends only). The broker is the only reader: agents
	// never receive a SecretProvider and never call ReadSecret.
	Secrets *secrets.Registry
	// Attestor, when set, attests the agent workload before any
	// exchange: the attested SPIFFE ID must match the agent's
	// registered SPIFFE ID, otherwise the exchange is denied and
	// audited. Nil (default) means no attestation enforcement —
	// the v0.1 behaviour, documented in docs/attestation.md.
	Attestor attest.Attestor
	// RemoteAttestor, when set alongside Attestor, attests chain
	// hops that run on other hosts (v1.3, spec §5): agents whose
	// AttestEndpoint is set are verified through it instead of the
	// local agent. Nil means a cross-host hop is refused.
	RemoteAttestor attest.RemoteAttestor
	// PDP is the policy decision point for per-call decisions.
	// Nil means the built-in engine (policy.BuiltinPDP).
	PDP policy.PDP
	// Approvals is the step-up workflow service (v0.4a). Nil means a
	// default service over DB is built lazily.
	Approvals *approvals.Service
	// Signals is the SSF/CAEP hub (v0.4d). When set, every Revoke
	// transmits a CAEP event to local consumers and HTTP receivers
	// after the state change. Nil means no signalling (v0.4c
	// behaviour). Transmission failure never fails the revoke.
	Signals *signals.Hub
	// Revocations is the shared revocation cache (v1.3, spec
	// §11/§13). When set, every Revoke records into it and every
	// Exchange consults it, so a revoke on one replica is honoured
	// immediately by every other replica — even one whose store
	// has not yet seen the mutation. Nil means revocation is
	// enforced from the store alone (v1.0 behaviour).
	Revocations *signals.SharedRevocationCache
	// Obs is the observability provider (nil = no-op tracing/metrics).
	Obs *observability.Provider
	// RateLimiter enforces per-agent / per-grant / per-destination
	// ceilings (v0.4b, spec §10). It is the ratelimit.Limiter
	// interface (v1.3): nil means a default in-memory limiter with
	// platform defaults is built lazily; server mode wires a
	// shared Postgres/Redis limiter so the ceiling is enforced
	// across replicas, not per replica.
	RateLimiter ratelimit.Limiter
	// limiterMu guards the lazy RateLimiter construction (v1.2:
	// concurrent exchanges used to race on the assignment).
	limiterMu sync.Mutex
	// ProofIssuer mints DPoP proof tokens bound to the downstream
	// call (v0.4b, spec §5). Nil means no downstream proof is
	// issued — the gateway then injects on audience binding alone.
	ProofIssuer proof.ProofToken
	// ProofVerifier checks a proof token presented with an
	// exchange (v0.4b). Nil means presented proofs are not
	// enforced (default, for rollout); set it together with
	// EnforceProof to require a proof on every exchange.
	ProofVerifier proof.ProofToken
	// Revokers maps provider name ("github", "google", "slack")
	// to the upstream revoker (v1.2). Nil or missing means the
	// provider is not configured for revocation and the revoke
	// stays local-only for that provider's grants.
	Revokers map[string]TokenRevoker
	// EnforceProof, when true with a ProofVerifier set, requires
	// every exchange to carry a valid proof token bound to POST
	// and the requested audience. A stolen session credential
	// alone cannot exchange.
	EnforceProof bool

	// Daily call quotas (v1.0, spec §7; v1.2 atomic reserve):
	// successful exchanges per (tenant, team) and per tenant,
	// reset at UTC midnight. The counters live in the store
	// (store.QuotaCounts / QuotaReserve / QuotaRelease), not here:
	// the in-memory DB keeps them under one lock and Postgres
	// reserves in a single statement, so N replicas racing at the
	// cap boundary can no longer overrun it. Counters are never
	// persisted across a restart (fail-open on quota only — every
	// other decision still fails closed).
}

// ReadSecret reads a named secret for a tenant via the default secret
// provider. Broker-only. The value is returned to the caller (the
// gateway) and must never be forwarded to an agent.
func (b *Broker) ReadSecret(tenantID, name string) (string, error) {
	ctx, span := b.obs().Start(context.Background(), "broker", "broker.read_secret",
		observability.Tenant(tenantID), observability.ProviderName("secret"))
	defer span.End()
	if b.Secrets == nil {
		err := fmt.Errorf("%w: no secret provider registry configured", secrets.ErrNotConfigured)
		b.obs().RecordError(ctx, span, "broker", "read_secret", err)
		b.obs().RecordSecretRead(ctx, "none", "error")
		return "", err
	}
	p, err := b.Secrets.Default()
	if err != nil {
		b.obs().RecordError(ctx, span, "broker", "read_secret", err)
		b.obs().RecordSecretRead(ctx, "none", "error")
		return "", err
	}
	span.SetAttributes(observability.ProviderName(p.Name()))
	s, err := p.Get(tenantID, name)
	if err != nil {
		b.obs().RecordError(ctx, span, "broker", "read_secret", err)
		b.obs().RecordSecretRead(ctx, p.Name(), "error")
		return "", err
	}
	// The secret name is not recorded: names can be sensitive.
	// Only the provider and the fact of a successful read are.
	b.obs().RecordSecretRead(ctx, p.Name(), "allow")
	return s.Value, nil
}

func (b *Broker) obs() *observability.Provider { return b.Obs }

// approvalsSvc returns the step-up service, building a default one
// over the broker's DB when none was wired in.
func (b *Broker) approvalsSvc() *approvals.Service {
	if b.Approvals != nil {
		return b.Approvals
	}
	return &approvals.Service{DB: b.DB, Now: b.Now, Policies: b.Policies}
}

func (b *Broker) pdp() policy.PDP {
	if b.PDP != nil {
		return b.PDP
	}
	return policy.BuiltinPDP{}
}

func (b *Broker) now() time.Time {
	if b.Now != nil {
		return b.Now()
	}
	return time.Now()
}

// revoked consults the shared revocation cache, if one is wired
// in. False means "not revoked in the cache" — the store checks in
// Exchange still apply.
func (b *Broker) revoked(kind, id string) bool {
	if b.Revocations == nil || id == "" {
		return false
	}
	return b.Revocations.Revoked(kind, id)
}

// limiter returns the configured RateLimiter, or lazily builds
// the default in-memory one (v1.2: guarded by limiterMu —
// concurrent exchanges used to race on the assignment).
func (b *Broker) limiter() ratelimit.Limiter {
	b.limiterMu.Lock()
	defer b.limiterMu.Unlock()
	if b.RateLimiter != nil {
		return b.RateLimiter
	}
	b.RateLimiter = ratelimit.New()
	return b.RateLimiter
}

// rateLimits resolves the effective per-scope limits from the
// applicable policies: most restrictive non-zero value wins,
// unset fields fall back to the platform default, and a policy
// can only narrow, never widen (ratelimit.Resolve).
func (b *Broker) rateLimits(tenantID string) (agent, grant, dest ratelimit.Limit) {
	var agentCfg, grantCfg, destCfg []ratelimit.Limit
	for _, p := range b.Policies(tenantID) {
		if p == nil || !p.Enabled {
			continue
		}
		agentCfg = append(agentCfg, ratelimit.Limit{PerMinute: p.RateLimitPerMinute, Burst: p.RateLimitBurst})
		grantCfg = append(grantCfg, ratelimit.Limit{PerMinute: p.RateLimitPerGrantPerMinute, Burst: p.RateLimitBurst})
		destCfg = append(destCfg, ratelimit.Limit{PerMinute: p.RateLimitPerDestinationPerMin, Burst: p.RateLimitBurst})
	}
	return ratelimit.Resolve(ratelimit.ScopeAgent, agentCfg...),
		ratelimit.Resolve(ratelimit.ScopeGrant, grantCfg...),
		ratelimit.Resolve(ratelimit.ScopeDestination, destCfg...)
}

// checkRateLimit enforces one scope's ceiling. On breach it audits
// the breach (decision "deny", action "rate_limit"), records the
// metric, and returns ErrRateLimited. A breach is an alert event,
// not a silent denial.
func (b *Broker) checkRateLimit(g *store.Grant, req ExchangeRequest, scope ratelimit.Scope, key string, lim ratelimit.Limit) error {
	if ok, wait := b.limiter().Allow(key, lim); !ok {
		detail := fmt.Sprintf("rate_limit_breach scope=%s limit=%d/min retry_after=%s", scope, lim.PerMinute, wait.Round(time.Second))
		b.audit(g, req, "rate_limit", "deny", detail)
		b.obs().RecordRateLimitBreach(context.Background(), string(scope), lim.PerMinute)
		return &RateLimitError{Scope: scope, Limit: lim.PerMinute, RetryAfter: wait}
	}
	return nil
}

// DestinationRateLimit enforces the per-destination ceiling for
// one audience (gateway path, v0.4b). The grant is needed for the
// audit record. A breach is audited and metered.
func (b *Broker) DestinationRateLimit(g *store.Grant, audience string) error {
	_, _, destLim := b.rateLimits(g.TenantID)
	req := ExchangeRequest{AgentID: g.AgentID, GrantID: g.ID, Audience: audience}
	return b.checkRateLimit(g, req, ratelimit.ScopeDestination, "dest:"+audience, destLim)
}

// RateLimitRemaining reports the remaining tokens per scope for a
// status endpoint. -1 means unlimited.
func (b *Broker) RateLimitRemaining(tenantID, agentID, grantID, destination string) map[string]float64 {
	agentLim, grantLim, destLim := b.rateLimits(tenantID)
	out := map[string]float64{}
	if agentID != "" {
		out["agent"] = b.limiter().Remaining("agent:"+agentID, agentLim)
	}
	if grantID != "" {
		out["grant"] = b.limiter().Remaining("grant:"+grantID, grantLim)
	}
	if destination != "" {
		out["destination"] = b.limiter().Remaining("dest:"+destination, destLim)
	}
	return out
}

// verifyPresentedProof checks the DPoP proof carried with an
// exchange, when enforcement is configured. The proof binds to
// method POST and the requested audience: a proof minted for a
// different audience cannot exchange here.
func (b *Broker) verifyPresentedProof(req ExchangeRequest) error {
	if b.ProofVerifier == nil || !b.EnforceProof {
		return nil
	}
	if req.ProofToken == "" {
		return ErrProofRequired
	}
	if err := b.ProofVerifier.Verify(req.ProofToken, proof.Claims{Method: "POST", URL: req.Audience}); err != nil {
		b.obs().RecordProofVerification(context.Background(), b.ProofVerifier.Type(), "deny")
		return fmt.Errorf("%w: %v", ErrProofRequired, err)
	}
	b.obs().RecordProofVerification(context.Background(), b.ProofVerifier.Type(), "allow")
	return nil
}

type ExchangeRequest struct {
	AgentID                string   `json:"agent_id"`
	SessionID              string   `json:"session_id"`
	GrantID                string   `json:"grant_id"`
	Audience               string   `json:"audience"`
	RequestedPermissionSet string   `json:"requested_permission_set"`
	ActChain               []string `json:"act_chain"`
	Tool                   string   `json:"tool"`
	// Arguments are the exact (redacted) arguments of the call, shown
	// to the approver when the PDP steps up. Never include secrets.
	Arguments map[string]any `json:"arguments,omitempty"`
	// ApprovalID resumes a call whose step-up approval was granted.
	// Empty for a first attempt.
	ApprovalID string `json:"approval_id,omitempty"`
	// ProofToken is a DPoP proof presented by the gateway with the
	// exchange (v0.4b). It must bind to method POST and the
	// requested audience. Required only when the broker is
	// configured with EnforceProof.
	ProofToken string `json:"proof_token,omitempty"`
	// DownstreamMethod/DownstreamURL describe the downstream call
	// the token is for (gateway path). When set and a ProofIssuer
	// is configured, Exchange returns a DPoP proof bound to them.
	DownstreamMethod string `json:"downstream_method,omitempty"`
	DownstreamURL    string `json:"downstream_url,omitempty"`
}

type ExchangeResult struct {
	AccessToken string   `json:"access_token"`
	TokenType   string   `json:"token_type"`
	ExpiresIn   int      `json:"expires_in"`
	Audience    string   `json:"audience"`
	Obligations []string `json:"obligations,omitempty"`
	Provider    string   `json:"provider"`
	Demo        bool     `json:"demo"` // true when the demo provider minted this token
	// DPoPProof is a proof token bound to the downstream call
	// (DownstreamMethod/DownstreamURL) and to this access token's
	// hash (v0.4b). The gateway must verify it before injecting
	// the token; a stolen bearer token alone does not replay.
	// Empty when no downstream call was described or no issuer
	// is configured.
	DPoPProof string `json:"dpop_proof,omitempty"`
	ProofType string `json:"proof_type,omitempty"` // "DPoP" when DPoPProof is set
	// EffectivePermissions is the intersection of every hop's live
	// grant permissions (spec §6, P6): the scopes this token was
	// actually minted with. Never broader than any hop's grant.
	EffectivePermissions []string `json:"effective_permissions,omitempty"`
}

var (
	ErrGrantRevoked   = errors.New("grant_revoked")
	ErrGrantExpired   = errors.New("grant_expired")
	ErrGrantNotFound  = errors.New("grant_not_found")
	ErrAgentSuspended = errors.New("agent_suspended")
	ErrAudience       = errors.New("audience_not_granted")
	ErrScope          = errors.New("scope_exceeds_grant")
	ErrPolicyDeny     = errors.New("policy_denied")
	// ErrRateLimited is returned when a per-agent, per-grant or
	// per-destination ceiling is hit (v0.4b). The API maps it to
	// 429 with a Retry-After; the breach is audited and metered.
	ErrRateLimited = errors.New("rate_limit_exceeded")
	// ErrProofRequired is returned when proof enforcement is on
	// and the exchange carries no (or an invalid) proof token.
	ErrProofRequired = errors.New("proof_token_required")
)

// TokenRevoker revokes a refresh token at the upstream provider
// (v1.2, spec §11). oauthproviders.Provider implements it. The
// broker calls it best-effort after a local revoke and audits the
// outcome; a provider failure never fails the local revoke.
type TokenRevoker interface {
	Revoke(refreshToken string) error
}

// RateLimitError is a rate-limit breach with the scope, the
// configured limit and how long to wait. errors.Is(err,
// ErrRateLimited) is true for it, so callers can map it to 429.
type RateLimitError struct {
	Scope      ratelimit.Scope
	Limit      int // per minute
	RetryAfter time.Duration
}

func (e *RateLimitError) Error() string {
	return fmt.Sprintf("rate_limit_exceeded: scope=%s limit=%d/min retry after %s",
		e.Scope, e.Limit, e.RetryAfter.Round(time.Second))
}

func (e *RateLimitError) Is(target error) bool { return target == ErrRateLimited }

// StepUpError is returned when the PDP steps a call up for human
// approval instead of allowing or denying it. The caller must get
// the approval granted (POST /v1/approvals/{id}/approve) and then
// retry the exchange with ApprovalID set. The approval is created
// by the broker, so the gateway never has to build one itself.
type StepUpError struct {
	ApprovalID string
	Reason     string
}

func (e *StepUpError) Error() string {
	return "step_up_required: " + e.Reason + " (approval " + e.ApprovalID + ")"
}

// Exchange validates grant + policy, then mints a short-lived,
// audience-bound token to the gateway only (never to the agent directly
// in production use — the gateway is the caller here).
func (b *Broker) Exchange(req ExchangeRequest) (res *ExchangeResult, err error) {
	start := time.Now()
	ctx, span := b.obs().Start(context.Background(), "broker", "broker.exchange",
		observability.Agent(req.AgentID), observability.Session(req.SessionID),
		observability.Grant(req.GrantID), observability.Audience(req.Audience),
		observability.Tool(req.Tool))
	defer func() {
		result := "allow"
		if err != nil {
			result = "deny"
			b.obs().RecordError(ctx, span, "broker", "exchange", err)
		}
		b.obs().RecordExchange(ctx, result, time.Since(start))
		span.End()
	}()
	now := b.now()
	grant, ok := b.DB.Grant(req.GrantID)
	if !ok {
		return nil, ErrGrantNotFound
	}
	span.SetAttributes(observability.Tenant(grant.TenantID))
	if grant.Revoked {
		b.audit(grant, req, "exchange", "deny", "grant_revoked")
		return nil, ErrGrantRevoked
	}
	// Shared revocation cache (v1.3): a revoke recorded by another
	// replica — or by a signal this replica has not applied to its
	// own store yet — denies here even when the local store still
	// shows the subject live.
	if b.revoked("grant", grant.ID) {
		b.audit(grant, req, "exchange", "deny", "grant_revoked (shared revocation cache)")
		return nil, ErrGrantRevoked
	}
	if b.revoked("user", grant.UserID) {
		b.audit(grant, req, "exchange", "deny", "user_revoked (shared revocation cache)")
		return nil, errors.New("user_revoked")
	}
	if b.revoked("agent", grant.AgentID) {
		b.audit(grant, req, "exchange", "deny", "agent_revoked (shared revocation cache)")
		return nil, ErrAgentSuspended
	}
	// A SCIM-deprovisioned user can never exchange again.
	if u, ok := b.DB.User(grant.UserID); ok && u.Deprovisioned {
		b.audit(grant, req, "exchange", "deny", "user_deprovisioned")
		return nil, errors.New("user_deprovisioned")
	}
	if now.After(grant.ExpiresAt) {
		b.audit(grant, req, "exchange", "deny", "grant_expired")
		return nil, ErrGrantExpired
	}
	// Sub-agent chain verification (v0.4e, spec §6/P6): the broker
	// verifies the act_chain itself — it is never trusted from the
	// caller. Every hop must be a real, live grant for the same user
	// and tenant, the leaf must be this grant's agent, depth must
	// be within the tenant's configured maximum, and the effective
	// permission is the intersection of every hop's permissions.
	// When an attestor is configured, chain verification also
	// attests every hop (v1.1 same-host, v1.3 cross-host): local
	// hops through the local attestor, cross-host hops through
	// the remote attestor. The old leaf-only attestation below
	// is subsumed by that.
	tenant, _ := b.DB.Tenant(grant.TenantID)
	var verified *chain.VerifiedChain
	if b.Attestor != nil || b.RemoteAttestor != nil {
		verified, err = chain.VerifyAttested(b.DB, tenant, grant, req.ActChain, now, b.Attestor, b.RemoteAttestor)
	} else {
		verified, err = chain.Verify(b.DB, tenant, grant, req.ActChain, now)
	}
	if err != nil {
		b.audit(grant, req, "exchange", "deny", "chain verification failed: "+err.Error())
		return nil, err
	}
	// Every audit record carries the full verified chain, including
	// for direct calls (a one-hop chain: the grant's agent).
	req.ActChain = verified.Agents
	agent, ok := b.DB.Agent(grant.AgentID)
	if !ok || agent.Suspended {
		return nil, ErrAgentSuspended
	}
	// A revoked session can no longer exchange, even if the grant lives.
	sess, _ := b.DB.Session(req.SessionID)
	if sess != nil && sess.Revoked {
		b.audit(grant, req, "exchange", "deny", "session_revoked")
		return nil, errors.New("session_revoked")
	}
	if req.SessionID != "" && b.revoked("session", req.SessionID) {
		b.audit(grant, req, "exchange", "deny", "session_revoked (shared revocation cache)")
		return nil, errors.New("session_revoked")
	}
	// Audience must be in the grant's services (RFC 8707 binding).
	audOK := false
	for _, s := range grant.Services {
		if s == req.Audience {
			audOK = true
		}
	}
	if !audOK {
		b.audit(grant, req, "exchange", "deny", "audience_not_granted")
		return nil, ErrAudience
	}
	// Scope: requested permission set must not exceed the grant.
	if req.RequestedPermissionSet != "" && req.RequestedPermissionSet != grant.PermissionSet {
		return nil, ErrScope
	}
	// Proof of possession (v0.4b): when enforcement is on, the
	// exchange must carry a valid DPoP proof bound to POST and
	// this audience. Checked before any minting.
	if err := b.verifyPresentedProof(req); err != nil {
		b.audit(grant, req, "exchange", "deny", "proof verification failed: "+err.Error())
		return nil, err
	}
	// Rate limits (v0.4b): per-agent and per-grant ceilings,
	// resolved from policy. A hijacked agent hits a ceiling in
	// minutes; the breach is audited and metered, not silent.
	agentLim, grantLim, _ := b.rateLimits(grant.TenantID)
	if err := b.checkRateLimit(grant, req, ratelimit.ScopeAgent, "agent:"+grant.AgentID, agentLim); err != nil {
		return nil, err
	}
	if err := b.checkRateLimit(grant, req, ratelimit.ScopeGrant, "grant:"+grant.ID, grantLim); err != nil {
		return nil, err
	}
	// Policy decision per call (fail closed). When the caller carries
	// an approved step-up approval, the PDP is not re-evaluated —
	// the human already decided this exact call; the approval's
	// binding is validated instead.
	callCount := 0
	if sess != nil {
		callCount = sess.CallCount
	}
	tool := req.Tool
	if tool == "" {
		tool = "http.fetch"
	}
	var approved *store.Approval
	teamID := ""
	if agent != nil {
		teamID = agent.TeamID
	}
	teamCalls, tenantCalls := b.DB.QuotaCounts(grant.TenantID, teamID)
	if req.ApprovalID != "" {
		a, err := b.approvalsSvc().ValidateForResume(req.ApprovalID, approvals.ResumeCall{
			AgentID: grant.AgentID, GrantID: grant.ID, SessionID: req.SessionID,
			Tool: tool, Audience: req.Audience,
		})
		if err != nil {
			b.audit(grant, req, "exchange", "deny", "approval resume refused: "+err.Error())
			return nil, err
		}
		// A resumed call was already approved by a human, but the
		// daily quota still applies — an approval is not a quota
		// exemption.
		if name, exceeded := policy.CheckQuota(b.Policies(grant.TenantID), grant.TenantID, teamID, teamCalls, tenantCalls); exceeded {
			b.audit(grant, req, "exchange", "deny", "daily call quota exhausted for policy "+name)
			return nil, fmt.Errorf("%w: daily call quota exhausted for policy %s", ErrPolicyDeny, name)
		}
		approved = a
	} else {
		dec := b.pdp().Evaluate(b.Policies(grant.TenantID), policy.Request{
			AgentID: grant.AgentID, SessionID: req.SessionID, TenantID: grant.TenantID, TeamID: teamID,
			GrantID: grant.ID, Tool: tool, Destination: req.Audience, CallCount: callCount,
			CallsToday: teamCalls, TenantCallsToday: tenantCalls,
		})
		switch dec.Decision {
		case policy.Allow:
			// proceed below
		case policy.StepUp:
			// v0.4a: a step-up is a workflow, not a denial. Create a
			// pending approval the human can release; the caller
			// retries with its ID once approved.
			teamID := ""
			if agent != nil {
				teamID = agent.TeamID
			}
			apr, err := b.approvalsSvc().Create(approvals.CreateRequest{
				TenantID: grant.TenantID, TeamID: teamID, AgentID: grant.AgentID,
				UserID: grant.UserID, GrantID: grant.ID, SessionID: req.SessionID,
				Tool: tool, Destination: req.Audience, Arguments: req.Arguments,
				SessionHistory: fmt.Sprintf("session %s: %d prior calls; grant %q", req.SessionID, callCount, grant.PermissionSet),
				Reason:         dec.Reason,
			})
			if err != nil {
				b.audit(grant, req, "exchange", "deny", "approval create failed: "+err.Error())
				return nil, err
			}
			b.audit(grant, req, "exchange", "step_up", "approval "+apr.ID+" requested: "+dec.Reason)
			return nil, &StepUpError{ApprovalID: apr.ID, Reason: dec.Reason}
		default:
			b.audit(grant, req, "exchange", "deny", "policy: "+dec.Reason)
			return nil, fmt.Errorf("%w: %s", ErrPolicyDeny, dec.Reason)
		}
	}
	conn, providerName, prov, err := b.exchangeProvider(req, grant)
	if err != nil {
		b.audit(grant, req, "exchange", "deny", err.Error())
		return nil, err
	}
	var refresh string
	if conn != nil && conn.EncryptedRefresh != "" {
		var err error
		// Team-scoped decrypt (v0.4e): try the agent's team, then
		// the grant user's team. A ciphertext sealed under any
		// other team's DEK fails both — team isolation is
		// cryptographic. Tenant-level ciphertexts (sealed before
		// teams existed, or with no team scope) fall back to the
		// tenant-level key as an explicit, separate step.
		teamIDs := []string{agent.TeamID}
		if u, ok := b.DB.User(grant.UserID); ok && u.TeamID != "" && u.TeamID != agent.TeamID {
			teamIDs = append(teamIDs, u.TeamID)
		}
		refresh, err = b.Vault.DecryptRefreshFor(conn.TenantID, teamIDs, conn.EncryptedRefresh)
		if err != nil {
			refresh, err = b.Vault.DecryptRefresh(conn.TenantID, conn.EncryptedRefresh)
		}
		if err != nil {
			return nil, fmt.Errorf("vault decrypt failed: %w", err)
		}
	}
	// Atomic quota reserve (v1.2): the PDP pre-check above used
	// counts read earlier, so two exchanges racing at the cap
	// boundary could both pass it. The reserve is the authoritative
	// gate — one statement in Postgres, one lock in-memory — and
	// it runs immediately before minting so a reserved slot is
	// never held across provider latency. A mint failure releases
	// the slot, so a failed mint never consumes quota.
	teamCap, tenantCap := policy.QuotaCaps(b.Policies(grant.TenantID), grant.TenantID, teamID)
	if _, _, reserved, err := b.DB.QuotaReserve(grant.TenantID, teamID, teamCap, tenantCap); err != nil {
		b.audit(grant, req, "exchange", "deny", "quota reserve failed: "+err.Error())
		return nil, fmt.Errorf("quota reserve failed: %w", err)
	} else if !reserved {
		b.audit(grant, req, "exchange", "deny", "daily call quota exhausted (atomic reserve)")
		return nil, fmt.Errorf("%w: daily call quota exhausted", ErrPolicyDeny)
	}
	// Mint with the chain's effective (intersected) permissions, not
	// the root grant's alone: a sub-agent can only narrow.
	token, expiresIn, err := prov.Mint(refresh, verified.EffectivePermissions, req.Audience)
	if err != nil {
		b.DB.QuotaRelease(grant.TenantID, teamID)
		return nil, fmt.Errorf("provider %s mint failed: %w", providerName, err)
	}
	if sess != nil {
		sess.CallCount++
		_ = b.DB.PutSession(sess)
	}
	// Single use: an approved approval is consumed only after the
	// resumed exchange has minted successfully, so a mint failure
	// leaves the approval usable for a retry.
	if approved != nil {
		if err := b.approvalsSvc().Consume(approved); err != nil {
			return nil, err
		}
	}
	b.auditExchangeAllow(grant, req, providerName, expiresIn)
	res = &ExchangeResult{
		AccessToken: token, TokenType: "Bearer", ExpiresIn: expiresIn,
		Audience: req.Audience, Provider: providerName, Demo: providerName == "demo",
		EffectivePermissions: verified.EffectivePermissions,
	}
	// Sender constraint (v0.4b): when the gateway described the
	// downstream call, bind the token to it with a DPoP proof.
	// The gateway verifies the proof before injecting the token;
	// a stolen bearer token alone does not replay.
	if b.ProofIssuer != nil && req.DownstreamMethod != "" && req.DownstreamURL != "" {
		if pt, err := b.ProofIssuer.Issue(proof.Claims{
			Method: req.DownstreamMethod, URL: req.DownstreamURL, Audience: req.Audience,
			AccessTokenHash: proof.AccessTokenHash(token),
		}); err == nil {
			res.DPoPProof = pt
			res.ProofType = b.ProofIssuer.Type()
		} else {
			// A proof-issuance failure must not silently downgrade
			// to bearer-only: fail the exchange instead.
			return nil, fmt.Errorf("proof issuance failed: %w", err)
		}
	}
	return res, nil
}

// providerForAudience maps an audience host to the OAuth provider
// that serves it. Unknown audiences fall back to "demo" only when
// the grant's connection is a demo connection; real providers are
// never silently replaced by the demo provider.
func providerForAudience(audience string) string {
	a := strings.ToLower(audience)
	switch {
	case strings.Contains(a, "github"):
		return "github"
	case strings.Contains(a, "google"), strings.Contains(a, "gmail"), strings.Contains(a, "googleapis"):
		return "google"
	case strings.Contains(a, "slack"):
		return "slack"
	default:
		return ""
	}
}

// Find the user's connection for this audience's provider.
// v0.3: prefer a connection whose Provider matches the audience's
// provider (github/google/slack); fall back to the user's first
// connection only if no provider-specific one exists. A real
// provider that is not registered is an error, never a silent
// demo fallback — a demo token must never be presented as a real
// provider token.
func (b *Broker) connectionFor(req ExchangeRequest, grant *store.Grant) (*store.Connection, string) {
	want := providerForAudience(req.Audience)
	var first *store.Connection
	for _, c := range b.DB.ListConnections(grant.TenantID) {
		if c.UserID != grant.UserID || c.TenantID != grant.TenantID {
			continue
		}
		if first == nil {
			first = c
		}
		if want != "" && c.Provider == want {
			return c, want
		}
	}
	if first != nil {
		return first, first.Provider
	}
	return nil, "demo"
}

// exchangeProvider resolves the provider for an exchange. It is
// separated from Exchange so tests can call it directly.
func (b *Broker) exchangeProvider(req ExchangeRequest, grant *store.Grant) (*store.Connection, string, Provider, error) {
	conn, providerName := b.connectionFor(req, grant)
	if providerName == "demo" {
		return conn, providerName, DemoProvider{}, nil
	}
	prov, ok := b.Providers[providerName]
	if !ok {
		return nil, providerName, nil, fmt.Errorf("oauth provider %s not configured (set AIP_%s_CLIENT_ID/SECRET, see docs/oauth-providers.md)", providerName, strings.ToUpper(providerName))
	}
	return conn, providerName, prov, nil
}

// MintLease creates a short-lived dynamic machine secret. The value is
// returned once, at mint time, and is never persisted to disk.
func (b *Broker) MintLease(tenantID, agentID, kind string, ttl time.Duration) (l *store.Lease, err error) {
	ctx, span := b.obs().Start(context.Background(), "broker", "broker.mint_lease",
		observability.Tenant(tenantID), observability.Agent(agentID))
	defer func() {
		if err != nil {
			b.obs().RecordError(ctx, span, "broker", "mint_lease", err)
		} else {
			b.obs().RecordMint(ctx, kind)
		}
		span.End()
	}()
	// Rate limit (v0.4b): machine-secret mints count against the
	// agent ceiling, so a compromised agent cannot mint leases
	// unboundedly either.
	agentLim, _, _ := b.rateLimits(tenantID)
	if ok, wait := b.limiter().Allow("agent:"+agentID, agentLim); !ok {
		b.obs().RecordRateLimitBreach(ctx, string(ratelimit.ScopeAgent), agentLim.PerMinute)
		return nil, &RateLimitError{Scope: ratelimit.ScopeAgent, Limit: agentLim.PerMinute, RetryAfter: wait}
	}
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	l = &store.Lease{
		ID:       fmt.Sprintf("lease_%s", hex.EncodeToString(raw[:8])),
		TenantID: tenantID, AgentID: agentID, Kind: kind,
		Value:     kind + "_" + hex.EncodeToString(raw),
		ExpiresAt: b.now().Add(ttl),
	}
	if err := b.DB.PutLease(l); err != nil {
		return nil, err
	}
	b.DB.AuditAppend(&store.AuditEvent{ID: fmt.Sprintf("evt_%d", b.now().UnixNano()), Timestamp: b.now(), TenantID: tenantID, Actor: agentID, Action: "mint", Decision: "allow", Detail: "machine lease kind=" + kind})
	return l, nil
}

// ExceptionTokenRequest mints a documented exception token
// (spec §2, §10, v0.4b): a CLI/SDK that cannot work through the
// gateway proxy may hold a token, but only 5–15 minutes, with
// scopes narrowed to a subset of the grant, a written
// justification, a review date, and — when PublicKeyX is supplied
// — DPoP-bound to the caller's key. The token value is returned
// once and never persisted; only its hash is stored.
type ExceptionTokenRequest struct {
	TenantID      string
	AgentID       string
	SessionID     string
	GrantID       string
	Audience      string
	Scopes        []string // must be a non-empty subset of the grant's permissions
	Justification string
	ReviewBy      time.Time // zero = 30 days from now
	TTLSeconds    int       // 300–900, default 600
	PublicKeyX    string    // base64url Ed25519 public key; when set, the token is DPoP-bound
	CreatedBy     string
}

type ExceptionTokenResult struct {
	Exception *store.TokenException
	Token     string // shown once, never persisted
	DPoPBound bool
}

// MintExceptionToken mints an exception token. It fails closed on
// every rule: unknown/revoked/expired grant, revoked session or
// suspended agent, empty or over-broad scopes, missing
// justification, or a TTL outside 5–15 minutes.
func (b *Broker) MintExceptionToken(req ExceptionTokenRequest) (*ExceptionTokenResult, error) {
	now := b.now()
	grant, ok := b.DB.Grant(req.GrantID)
	if !ok {
		return nil, ErrGrantNotFound
	}
	if grant.TenantID != req.TenantID || grant.AgentID != req.AgentID {
		return nil, errors.New("grant does not belong to this tenant/agent")
	}
	if grant.Revoked {
		return nil, ErrGrantRevoked
	}
	if now.After(grant.ExpiresAt) {
		return nil, ErrGrantExpired
	}
	if agent, ok := b.DB.Agent(req.AgentID); !ok || agent.Suspended {
		return nil, ErrAgentSuspended
	}
	if sess, _ := b.DB.Session(req.SessionID); sess != nil && sess.Revoked {
		return nil, errors.New("session_revoked")
	}
	if len(req.Scopes) == 0 {
		return nil, errors.New("exception scopes must narrow the grant (non-empty subset)")
	}
	allowed := map[string]bool{}
	for _, p := range grant.Permissions {
		allowed[p] = true
	}
	for _, s := range req.Scopes {
		if !allowed[s] {
			return nil, fmt.Errorf("exception scope %q exceeds grant permissions", s)
		}
	}
	if strings.TrimSpace(req.Justification) == "" {
		return nil, errors.New("exception requires a written justification")
	}
	ttl := req.TTLSeconds
	if ttl == 0 {
		ttl = 600
	}
	if ttl < 300 || ttl > 900 {
		return nil, errors.New("exception TTL must be 5–15 minutes")
	}
	reviewBy := req.ReviewBy
	if reviewBy.IsZero() {
		reviewBy = now.Add(30 * 24 * time.Hour)
	}
	dpopBound := false
	if req.PublicKeyX != "" {
		if _, err := base64.RawURLEncoding.DecodeString(req.PublicKeyX); err != nil {
			return nil, fmt.Errorf("public_key_x must be base64url: %w", err)
		}
		dpopBound = true
	}
	// Mint through the same provider path as Exchange, with the
	// narrowed scopes.
	provReq := ExchangeRequest{AgentID: req.AgentID, SessionID: req.SessionID, GrantID: req.GrantID, Audience: req.Audience}
	conn, providerName, prov, err := b.exchangeProvider(provReq, grant)
	if err != nil {
		return nil, err
	}
	var refresh string
	if conn != nil && conn.EncryptedRefresh != "" {
		refresh, err = b.Vault.DecryptRefresh(conn.TenantID, conn.EncryptedRefresh)
		if err != nil {
			return nil, fmt.Errorf("vault decrypt failed: %w", err)
		}
	}
	token, _, err := prov.Mint(refresh, req.Scopes, req.Audience)
	if err != nil {
		return nil, fmt.Errorf("provider %s mint failed: %w", providerName, err)
	}
	raw := make([]byte, 8)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(token))
	exc := &store.TokenException{
		ID: fmt.Sprintf("exc_%s", hex.EncodeToString(raw)), TenantID: req.TenantID,
		AgentID: req.AgentID, SessionID: req.SessionID, GrantID: req.GrantID,
		Audience: req.Audience, Scopes: req.Scopes, Justification: req.Justification,
		ReviewBy: reviewBy, DPoPBound: dpopBound, PublicKeyX: req.PublicKeyX,
		TokenHash: hex.EncodeToString(sum[:]), ExpiresAt: now.Add(time.Duration(ttl) * time.Second),
		CreatedBy: req.CreatedBy, CreatedAt: now,
	}
	if err := b.DB.PutTokenException(exc); err != nil {
		return nil, err
	}
	b.DB.AuditAppend(&store.AuditEvent{ID: fmt.Sprintf("evt_%d", now.UnixNano()), Timestamp: now,
		TenantID: req.TenantID, Actor: req.AgentID, Subject: grant.UserID, GrantID: req.GrantID,
		Action: "token_exception_mint", Destination: req.Audience, Decision: "allow",
		Detail: fmt.Sprintf("exception %s audience=%s scopes=%d dpop_bound=%v ttl=%ds justification=%q", exc.ID, req.Audience, len(req.Scopes), dpopBound, ttl, req.Justification)})
	b.obs().RecordExceptionToken(context.Background(), "allow")
	return &ExceptionTokenResult{Exception: exc, Token: token, DPoPBound: dpopBound}, nil
}

// VerifyExceptionProof checks a DPoP proof presented with an
// exception token, using the public key recorded at mint time.
// It is how a downstream service (or a verification endpoint)
// confirms the token holder owns the key — a stolen exception
// token without the key does not verify. Non-DPoP exceptions
// cannot be proof-verified; they are bearer tokens by design,
// which is why the docs require a review date for them.
func (b *Broker) VerifyExceptionProof(exceptionID, proofToken, method, url string) error {
	exc, ok := b.DB.TokenException(exceptionID)
	if !ok {
		return errors.New("token exception not found")
	}
	if exc.Revoked {
		return errors.New("token exception revoked")
	}
	if b.now().After(exc.ExpiresAt) {
		return errors.New("token exception expired")
	}
	if !exc.DPoPBound {
		return errors.New("token exception is not DPoP-bound; proof verification not applicable")
	}
	pubBytes, err := base64.RawURLEncoding.DecodeString(exc.PublicKeyX)
	if err != nil || len(pubBytes) != 32 {
		return errors.New("recorded public key is invalid")
	}
	// VerifyWithKey checks method, URL, signature, freshness
	// and replay against the recorded key. (The downstream
	// service should additionally check the proof's ath against
	// the presented access token; this endpoint verifies the
	// holder owns the recorded key.)
	return proof.VerifyWithKey(proofToken, proof.Claims{Method: method, URL: url},
		ed25519.PublicKey(pubBytes), b.now())
}

func (b *Broker) audit(g *store.Grant, req ExchangeRequest, action, decision, detail string) {
	agent := ""
	if a, ok := b.DB.Agent(g.AgentID); ok {
		agent = a.SPIFFEID
	}
	b.DB.AuditAppend(&store.AuditEvent{
		ID: fmt.Sprintf("evt_%d", time.Now().UnixNano()), Timestamp: b.now(),
		TenantID: g.TenantID, Actor: agent, Subject: g.UserID, ActChain: req.ActChain,
		GrantID: g.ID, PermissionSet: g.PermissionSet, Action: action,
		Arguments:   store.RedactArguments(req.Arguments),
		Destination: req.Audience, Decision: decision, Detail: detail,
	})
}

// auditExchangeAllow records a successful exchange, including the
// expiry of the token that was minted (spec §11).
func (b *Broker) auditExchangeAllow(g *store.Grant, req ExchangeRequest, providerName string, expiresIn int) {
	agent := ""
	if a, ok := b.DB.Agent(g.AgentID); ok {
		agent = a.SPIFFEID
	}
	exp := b.now().Add(time.Duration(expiresIn) * time.Second)
	b.DB.AuditAppend(&store.AuditEvent{
		ID: fmt.Sprintf("evt_%d", time.Now().UnixNano()), Timestamp: b.now(),
		TenantID: g.TenantID, Actor: agent, Subject: g.UserID, ActChain: req.ActChain,
		GrantID: g.ID, PermissionSet: g.PermissionSet, Action: "exchange",
		Arguments:      store.RedactArguments(req.Arguments),
		TokenExpiresAt: &exp, Destination: req.Audience, Decision: "allow",
		Detail: "provider=" + providerName + " audience=" + req.Audience,
	})
}

// revokeExceptions revokes every live exception token matching
// pred (e.g. all tokens for a session that just ended) and
// returns how many were revoked. Exception tokens are
// auto-revoked on session end, agent suspension and user
// deprovisioning — a token a CLI holds must not outlive the
// session that justified it.
func (b *Broker) revokeExceptions(pred func(*store.TokenException) bool) int {
	n := 0
	now := b.now()
	for _, e := range b.DB.ListTokenExceptions("") {
		if e.Revoked || !pred(e) {
			continue
		}
		e.Revoked = true
		if err := b.DB.PutTokenException(e); err != nil {
			continue
		}
		n++
		b.DB.AuditAppend(&store.AuditEvent{ID: fmt.Sprintf("evt_%d", now.UnixNano()), Timestamp: now,
			TenantID: e.TenantID, Actor: "control-plane", GrantID: e.GrantID,
			Action: "token_exception_revoke", Destination: e.Audience, Decision: "allow",
			Detail: "exception " + e.ID + " revoked by cascade"})
	}
	return n
}

// Revoke cascades: grant | session | agent | user. After the state
// change it transmits a CAEP revocation signal (v0.4d) when a
// Signals hub is wired in. Transmission failure is recorded in the
// audit log but never fails the revoke itself.
func (b *Broker) Revoke(kind, id, reason string) (int, error) {
	return b.revoke(kind, id, reason, true)
}

// RevokeFromSignal applies a revocation that arrived as an inbound
// SSF/CAEP signal (POST /v1/signals/receive). It performs the same
// state change as Revoke but does NOT re-transmit — otherwise
// signals would echo forever between two servers.
func (b *Broker) RevokeFromSignal(kind, id, reason string) (int, error) {
	return b.revoke(kind, id, reason, false)
}

func (b *Broker) revoke(kind, id, reason string, transmit bool) (n int, err error) {
	ctx, span := b.obs().Start(context.Background(), "broker", "broker.revoke",
		observability.Attr("aip.revoke_kind", kind), observability.Attr("aip.revoke_id", id))
	defer func() {
		if err != nil {
			b.obs().RecordError(ctx, span, "broker", "revoke", err)
		} else {
			b.obs().RecordRevoke(ctx, kind, n)
		}
		span.End()
	}()
	now := b.now()
	n = 0
	tenantID := ""
	// revokedGrants collects the grants this call actually revoked,
	// so provider-side revocation (below) only runs for grants
	// whose state changed here — not for grants revoked long ago.
	var revokedGrants []*store.Grant
	switch strings.ToLower(kind) {
	case "grant":
		if g, ok := b.DB.Grant(id); ok && !g.Revoked {
			g.Revoked = true
			g.RevokedReason = reason
			tenantID = g.TenantID
			if err := b.DB.PutGrant(g); err != nil {
				return 0, err
			}
			n++
			revokedGrants = append(revokedGrants, g)
			b.DB.AuditAppend(&store.AuditEvent{ID: fmt.Sprintf("evt_%d", now.UnixNano()), Timestamp: now, TenantID: g.TenantID, Actor: "control-plane", GrantID: g.ID, Action: "revoke", Decision: "allow", Detail: "grant revoked: " + reason})
		}
		n += b.revokeExceptions(func(e *store.TokenException) bool { return e.GrantID == id })
	case "session":
		if s, ok := b.DB.Session(id); ok && !s.Revoked {
			s.Revoked = true
			tenantID = s.TenantID
			if err := b.DB.PutSession(s); err != nil {
				return 0, err
			}
			n++
		}
		n += b.revokeExceptions(func(e *store.TokenException) bool { return e.SessionID == id })
	case "agent":
		if a, ok := b.DB.Agent(id); ok && !a.Suspended {
			a.Suspended = true
			tenantID = a.TenantID
			if err := b.DB.PutAgent(a); err != nil {
				return 0, err
			}
			n++
			for _, g := range b.DB.ListGrants("") {
				if g.AgentID == id && !g.Revoked {
					g.Revoked = true
					g.RevokedReason = reason
					if err := b.DB.PutGrant(g); err != nil {
						return 0, err
					}
					n++
					revokedGrants = append(revokedGrants, g)
					b.DB.AuditAppend(&store.AuditEvent{ID: fmt.Sprintf("evt_%d", now.UnixNano()), Timestamp: now, TenantID: g.TenantID, Actor: "control-plane", GrantID: g.ID, Action: "revoke", Decision: "allow", Detail: "grant revoked by agent cascade: " + reason})
				}
			}
		}
		n += b.revokeExceptions(func(e *store.TokenException) bool { return e.AgentID == id })
	case "user":
		for _, g := range b.DB.ListGrants("") {
			if g.UserID == id && !g.Revoked {
				if tenantID == "" {
					tenantID = g.TenantID
				}
				g.Revoked = true
				g.RevokedReason = reason
				if err := b.DB.PutGrant(g); err != nil {
					return 0, err
				}
				n++
				revokedGrants = append(revokedGrants, g)
				b.DB.AuditAppend(&store.AuditEvent{ID: fmt.Sprintf("evt_%d", now.UnixNano()), Timestamp: now, TenantID: g.TenantID, Actor: "control-plane", GrantID: g.ID, Action: "revoke", Decision: "allow", Detail: "grant revoked by user cascade: " + reason})
			}
		}
		n += b.revokeExceptions(func(e *store.TokenException) bool {
			if g, ok := b.DB.Grant(e.GrantID); ok {
				return g.UserID == id
			}
			return false
		})
	default:
		return 0, errors.New("revoke kind must be grant|session|agent|user")
	}
	// Provider-side revocation (v1.2): tell each upstream provider
	// the refresh token is dead, so a stolen refresh cannot mint
	// new access tokens. Best-effort and audited per grant; a
	// provider failure never fails the local revoke.
	b.revokeAtProviders(revokedGrants, reason, now)
	// Shared revocation cache (v1.3): record the revocation so
	// every other replica denies immediately, even before it
	// applies the SSF signal or re-reads the store. A recording
	// failure is audited, never returned — the store mutation
	// already happened.
	if n > 0 && b.Revocations != nil {
		if err := b.Revocations.Record(context.Background(), strings.ToLower(kind), id, tenantID, reason, now); err != nil {
			b.DB.AuditAppend(&store.AuditEvent{ID: fmt.Sprintf("evt_%d", now.UnixNano()), Timestamp: now, TenantID: tenantID, Actor: "control-plane", GrantID: id, Action: "revocation_cache_record", Decision: "deny", Detail: "shared revocation record failed (revoke still applied): " + err.Error()})
		}
	}
	// SSF/CAEP propagation (v0.4d): transmit after the state change,
	// only when something actually changed. A transmission failure
	// is audited, never returned — the revoke already happened.
	if transmit && n > 0 && b.Signals != nil {
		ev := signals.Event{
			Type:     signals.EventTypeForKind(kind),
			Subject:  signals.Subject{Kind: strings.ToLower(kind), ID: id, TenantID: tenantID},
			Reason:   reason,
			Actor:    "control-plane",
			IssuedAt: now,
		}
		if err := b.Signals.Transmit(context.Background(), ev); err != nil {
			b.DB.AuditAppend(&store.AuditEvent{ID: fmt.Sprintf("evt_%d", now.UnixNano()), Timestamp: now, TenantID: tenantID, Actor: "control-plane", GrantID: id, Action: "signal_transmit", Decision: "deny", Detail: "signal delivery failed (revoke still applied): " + err.Error()})
		}
	}
	return n, nil
}

// revokeAtProviders revokes each revoked grant's refresh token at
// its upstream provider (v1.2). Best-effort: every outcome is
// audited (action "provider_revoke"), failures never fail the local
// revoke, and a grant with no connection, no revoker, or a demo
// provider is skipped silently — the local revoke is what matters.
func (b *Broker) revokeAtProviders(grants []*store.Grant, reason string, now time.Time) {
	if len(b.Revokers) == 0 {
		return
	}
	for _, g := range grants {
		provider := ""
		if len(g.Services) > 0 {
			provider = providerForAudience(g.Services[0])
		}
		revoker, ok := b.Revokers[provider]
		if !ok || revoker == nil || provider == "" || provider == "demo" {
			continue
		}
		refresh, err := b.decryptGrantRefresh(g)
		if err != nil {
			b.DB.AuditAppend(&store.AuditEvent{ID: fmt.Sprintf("evt_%d", now.UnixNano()), Timestamp: now, TenantID: g.TenantID, Actor: "control-plane", GrantID: g.ID, Action: "provider_revoke", Decision: "deny", Detail: "provider " + provider + " revoke skipped (refresh unreadable): " + reason})
			continue
		}
		if err := revoker.Revoke(refresh); err != nil {
			b.DB.AuditAppend(&store.AuditEvent{ID: fmt.Sprintf("evt_%d", now.UnixNano()), Timestamp: now, TenantID: g.TenantID, Actor: "control-plane", GrantID: g.ID, Action: "provider_revoke", Decision: "deny", Detail: "provider " + provider + " revoke failed (local revoke still applied): " + err.Error()})
			continue
		}
		b.DB.AuditAppend(&store.AuditEvent{ID: fmt.Sprintf("evt_%d", now.UnixNano()), Timestamp: now, TenantID: g.TenantID, Actor: "control-plane", GrantID: g.ID, Action: "provider_revoke", Decision: "allow", Detail: "provider " + provider + " revoked refresh token: " + reason})
	}
}

// decryptGrantRefresh decrypts a grant's connection refresh token
// (same team-fallback logic as Exchange: the agent's team, then the
// grant user's team, then the tenant-level key).
func (b *Broker) decryptGrantRefresh(g *store.Grant) (string, error) {
	var conn *store.Connection
	for _, c := range b.DB.ListConnections(g.TenantID) {
		if c.UserID != g.UserID {
			continue
		}
		if conn == nil {
			conn = c
		}
		if len(g.Services) > 0 && c.Provider == providerForAudience(g.Services[0]) {
			conn = c
			break
		}
	}
	if conn == nil || conn.EncryptedRefresh == "" {
		return "", errors.New("no connection with a stored refresh token for grant " + g.ID)
	}
	teamIDs := []string{}
	if a, ok := b.DB.Agent(g.AgentID); ok && a.TeamID != "" {
		teamIDs = append(teamIDs, a.TeamID)
	}
	if u, ok := b.DB.User(g.UserID); ok && u.TeamID != "" {
		teamIDs = append(teamIDs, u.TeamID)
	}
	refresh, err := b.Vault.DecryptRefreshFor(conn.TenantID, teamIDs, conn.EncryptedRefresh)
	if err != nil {
		refresh, err = b.Vault.DecryptRefresh(conn.TenantID, conn.EncryptedRefresh)
	}
	return refresh, err
}
