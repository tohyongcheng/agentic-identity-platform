// Package broker implements RFC 8693-style token exchange, machine-secret
// minting and cascading revocation (spec §6, §8). The broker is the ONLY
// component that can read a stored refresh token, and it never returns one.
package broker

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/approvals"
	"github.com/tohyongcheng/agentic-identity-platform/internal/attest"
	"github.com/tohyongcheng/agentic-identity-platform/internal/observability"
	"github.com/tohyongcheng/agentic-identity-platform/internal/policy"
	"github.com/tohyongcheng/agentic-identity-platform/internal/secrets"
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
	// PDP is the policy decision point for per-call decisions.
	// Nil means the built-in engine (policy.BuiltinPDP).
	PDP policy.PDP
	// Approvals is the step-up workflow service (v0.4a). Nil means a
	// default service over DB is built lazily.
	Approvals *approvals.Service
	// Obs is the observability provider (nil = no-op tracing/metrics).
	Obs *observability.Provider

	// Daily call quotas (v1.0, spec §7): successful exchanges per
	// (tenant, team) and per tenant, reset at UTC midnight. These
	// counters are in-process only — a multi-replica deployment
	// enforces them per replica, so the effective ceiling is
	// replicas × cap. A shared (Redis/Postgres) counter is a v1.1
	// item; see docs/ha.md. Counters are never persisted: a restart
	// resets the day's counts (fail-open on quota only — every
	// other decision still fails closed).
	quotaMu     sync.Mutex
	quotaDay    string
	quotaTeam   map[string]int
	quotaTenant map[string]int
}

// quotaCounts returns today's successful-exchange counts for the
// agent's team and tenant. teamID "" counts under the tenant key
// only.
func (b *Broker) quotaCounts(tenantID, teamID string) (teamCalls, tenantCalls int) {
	b.quotaMu.Lock()
	defer b.quotaMu.Unlock()
	b.quotaResetLocked()
	if teamID != "" {
		teamCalls = b.quotaTeam[tenantID+"/"+teamID]
	}
	tenantCalls = b.quotaTenant[tenantID]
	return teamCalls, tenantCalls
}

// quotaRecord counts one successful exchange for the team and tenant.
func (b *Broker) quotaRecord(tenantID, teamID string) {
	b.quotaMu.Lock()
	defer b.quotaMu.Unlock()
	b.quotaResetLocked()
	if b.quotaTeam == nil {
		b.quotaTeam = map[string]int{}
	}
	if b.quotaTenant == nil {
		b.quotaTenant = map[string]int{}
	}
	if teamID != "" {
		b.quotaTeam[tenantID+"/"+teamID]++
	}
	b.quotaTenant[tenantID]++
}

// quotaResetLocked clears the counters when the UTC day has rolled
// over. Caller must hold quotaMu.
func (b *Broker) quotaResetLocked() {
	day := b.now().UTC().Format("2006-01-02")
	if b.quotaDay == day {
		return
	}
	b.quotaDay = day
	b.quotaTeam = map[string]int{}
	b.quotaTenant = map[string]int{}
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
}

type ExchangeResult struct {
	AccessToken string   `json:"access_token"`
	TokenType   string   `json:"token_type"`
	ExpiresIn   int      `json:"expires_in"`
	Audience    string   `json:"audience"`
	Obligations []string `json:"obligations,omitempty"`
	Provider    string   `json:"provider"`
	Demo        bool     `json:"demo"` // true when the demo provider minted this token
}

var (
	ErrGrantRevoked   = errors.New("grant_revoked")
	ErrGrantExpired   = errors.New("grant_expired")
	ErrGrantNotFound  = errors.New("grant_not_found")
	ErrAgentSuspended = errors.New("agent_suspended")
	ErrAudience       = errors.New("audience_not_granted")
	ErrScope          = errors.New("scope_exceeds_grant")
	ErrPolicyDeny     = errors.New("policy_denied")
)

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
	// A SCIM-deprovisioned user can never exchange again.
	if u, ok := b.DB.User(grant.UserID); ok && u.Deprovisioned {
		b.audit(grant, req, "exchange", "deny", "user_deprovisioned")
		return nil, errors.New("user_deprovisioned")
	}
	if now.After(grant.ExpiresAt) {
		b.audit(grant, req, "exchange", "deny", "grant_expired")
		return nil, ErrGrantExpired
	}
	if len(req.ActChain) > 3 {
		return nil, errors.New("delegation depth exceeds maximum (3)")
	}
	agent, ok := b.DB.Agent(grant.AgentID)
	if !ok || agent.Suspended {
		return nil, ErrAgentSuspended
	}
	// Attestation enforcement (v0.2): if an attestor is configured,
	// the workload must prove it is the registered SPIFFE identity.
	if b.Attestor != nil {
		at, err := b.Attestor.Attest(context.Background(), attest.AttestRequest{SPIFFEID: agent.SPIFFEID})
		if err != nil {
			b.audit(grant, req, "exchange", "deny", "attestation failed: "+err.Error())
			return nil, fmt.Errorf("attestation failed: %w", err)
		}
		if at.SPIFFEID != agent.SPIFFEID {
			b.audit(grant, req, "exchange", "deny", "attestation SPIFFE ID mismatch")
			return nil, errors.New("attestation SPIFFE ID mismatch")
		}
	}
	// A revoked session can no longer exchange, even if the grant lives.
	sess, _ := b.DB.Session(req.SessionID)
	if sess != nil && sess.Revoked {
		b.audit(grant, req, "exchange", "deny", "session_revoked")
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
	teamCalls, tenantCalls := b.quotaCounts(grant.TenantID, teamID)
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
		refresh, err = b.Vault.DecryptRefresh(conn.TenantID, conn.EncryptedRefresh)
		if err != nil {
			return nil, fmt.Errorf("vault decrypt failed: %w", err)
		}
	}
	token, expiresIn, err := prov.Mint(refresh, grant.Permissions, req.Audience)
	if err != nil {
		return nil, fmt.Errorf("provider %s mint failed: %w", providerName, err)
	}
	if sess != nil {
		sess.CallCount++
		_ = b.DB.PutSession(sess)
	}
	// v1.0: count the successful exchange against the team and
	// tenant daily quotas (denied / stepped-up calls never count).
	b.quotaRecord(grant.TenantID, teamID)
	// Single use: an approved approval is consumed only after the
	// resumed exchange has minted successfully, so a mint failure
	// leaves the approval usable for a retry.
	if approved != nil {
		if err := b.approvalsSvc().Consume(approved); err != nil {
			return nil, err
		}
	}
	b.audit(grant, req, "exchange", "allow", "provider="+providerName+" audience="+req.Audience)
	return &ExchangeResult{
		AccessToken: token, TokenType: "Bearer", ExpiresIn: expiresIn,
		Audience: req.Audience, Provider: providerName, Demo: providerName == "demo",
	}, nil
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

func (b *Broker) audit(g *store.Grant, req ExchangeRequest, action, decision, detail string) {
	agent := ""
	if a, ok := b.DB.Agent(g.AgentID); ok {
		agent = a.SPIFFEID
	}
	b.DB.AuditAppend(&store.AuditEvent{
		ID: fmt.Sprintf("evt_%d", time.Now().UnixNano()), Timestamp: b.now(),
		TenantID: g.TenantID, Actor: agent, Subject: g.UserID, ActChain: req.ActChain,
		GrantID: g.ID, Action: action, Destination: req.Audience, Decision: decision, Detail: detail,
	})
}

// Revoke cascades: grant | session | agent | user.
func (b *Broker) Revoke(kind, id, reason string) (n int, err error) {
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
	switch strings.ToLower(kind) {
	case "grant":
		if g, ok := b.DB.Grant(id); ok && !g.Revoked {
			g.Revoked = true
			g.RevokedReason = reason
			if err := b.DB.PutGrant(g); err != nil {
				return 0, err
			}
			n++
			b.DB.AuditAppend(&store.AuditEvent{ID: fmt.Sprintf("evt_%d", now.UnixNano()), Timestamp: now, TenantID: g.TenantID, Actor: "control-plane", GrantID: g.ID, Action: "revoke", Decision: "allow", Detail: "grant revoked: " + reason})
		}
	case "session":
		if s, ok := b.DB.Session(id); ok && !s.Revoked {
			s.Revoked = true
			if err := b.DB.PutSession(s); err != nil {
				return 0, err
			}
			n++
		}
	case "agent":
		if a, ok := b.DB.Agent(id); ok && !a.Suspended {
			a.Suspended = true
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
					b.DB.AuditAppend(&store.AuditEvent{ID: fmt.Sprintf("evt_%d", now.UnixNano()), Timestamp: now, TenantID: g.TenantID, Actor: "control-plane", GrantID: g.ID, Action: "revoke", Decision: "allow", Detail: "grant revoked by agent cascade: " + reason})
				}
			}
		}
	case "user":
		for _, g := range b.DB.ListGrants("") {
			if g.UserID == id && !g.Revoked {
				g.Revoked = true
				g.RevokedReason = reason
				if err := b.DB.PutGrant(g); err != nil {
					return 0, err
				}
				n++
				b.DB.AuditAppend(&store.AuditEvent{ID: fmt.Sprintf("evt_%d", now.UnixNano()), Timestamp: now, TenantID: g.TenantID, Actor: "control-plane", GrantID: g.ID, Action: "revoke", Decision: "allow", Detail: "grant revoked by user cascade: " + reason})
			}
		}
	default:
		return 0, errors.New("revoke kind must be grant|session|agent|user")
	}
	return n, nil
}
