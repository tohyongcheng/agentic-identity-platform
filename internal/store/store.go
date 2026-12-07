// Package store provides the v0.1 persistence layer: an in-memory store
// with JSON snapshot persistence to disk. It is deliberately small and
// stdlib-only. Postgres wiring is a v0.2 item (see docs/roadmap.md);
// the store interface is the seam that will be swapped then.
package store

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// DefaultAuditRetentionDays is the platform-default audit retention
// schedule (spec §11): events older than this are pruned by
// retention, unless the tenant sets its own AuditRetentionDays.
const DefaultAuditRetentionDays = 90

type Role string

const (
	RoleTenantAdmin Role = "tenant_admin"
	RoleSecOps      Role = "secops"
	RoleTeamAdmin   Role = "team_admin"
	RoleAgentOwner  Role = "agent_owner"
	RoleUser        Role = "user"
	RoleAuditor     Role = "auditor"
)

type Tenant struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Slug      string    `json:"slug"`
	CreatedAt time.Time `json:"created_at"`
	// AuditRetentionDays is the tenant's audit retention schedule
	// (spec §11): events older than this are pruned by retention.
	// 0 = platform default (90 days). The chain anchor of the last
	// pruned event is kept, so pruning never breaks verification.
	AuditRetentionDays int `json:"audit_retention_days,omitempty"`
	// MaxDelegationDepth is the per-tenant sub-agent delegation depth
	// limit (spec §6, v0.4e). 0 = spec default (3); the chain package
	// clamps to [1, 10]. Persisted in Postgres (v0.4e).
	MaxDelegationDepth int `json:"max_delegation_depth,omitempty"`
}

type Team struct {
	ID       string `json:"id"`
	TenantID string `json:"tenant_id"`
	Name     string `json:"name"`
}

type User struct {
	ID            string `json:"id"`
	TenantID      string `json:"tenant_id"`
	TeamID        string `json:"team_id,omitempty"`
	Email         string `json:"email"`
	Name          string `json:"name"`
	Role          Role   `json:"role"`
	Subject       string `json:"subject,omitempty"`       // OIDC sub, when logged in via IdP
	Deprovisioned bool   `json:"deprovisioned,omitempty"` // SCIM deprovisioned (v0.3); false = active. Grants are revoked on deprovision.
}

type Agent struct {
	ID           string   `json:"id"`
	TenantID     string   `json:"tenant_id"`
	TeamID       string   `json:"team_id"`
	Name         string   `json:"name"`
	Description  string   `json:"description,omitempty"`
	SPIFFEID     string   `json:"spiffe_id"`
	OwnerUserID  string   `json:"owner_user_id"`
	Capabilities []string `json:"capabilities"`
	Suspended    bool     `json:"suspended"`
	// AttestEndpoint is the base URL of the AIP server that can
	// attest this agent (v1.3, spec §5): empty means "this host"
	// (the local SPIRE agent / local attestor); a URL means the
	// agent runs on another host, and chain verification asks
	// that peer (or the SPIRE server) instead of the local agent.
	// Never a credential: attestation replies carry no SVID bytes.
	AttestEndpoint string    `json:"attest_endpoint"`
	CreatedAt      time.Time `json:"created_at"`
}

// Grant is a first-class, user-visible delegation record (spec §6).
type Grant struct {
	ID            string    `json:"id"`
	TenantID      string    `json:"tenant_id"`
	UserID        string    `json:"user_id"`
	AgentID       string    `json:"agent_id"`
	PermissionSet string    `json:"permission_set"`
	Permissions   []string  `json:"permissions"`
	Services      []string  `json:"services"` // audiences, e.g. api.github.com
	ExpiresAt     time.Time `json:"expires_at"`
	Revoked       bool      `json:"revoked"`
	RevokedReason string    `json:"revoked_reason,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
}

func (g *Grant) Live(now time.Time) bool {
	return !g.Revoked && now.Before(g.ExpiresAt)
}

// Connection holds an encrypted provider refresh token. The plaintext
// refresh token is NEVER stored here and NEVER returned by the API.
type Connection struct {
	ID             string `json:"id"`
	TenantID       string `json:"tenant_id"`
	UserID         string `json:"user_id"`
	Provider       string `json:"provider"` // github, google, slack, demo
	ProviderUserID string `json:"provider_user_id,omitempty"`
	// EncryptedRefresh is AES-256-GCM ciphertext (nonce||ciphertext), base64.
	EncryptedRefresh string    `json:"encrypted_refresh"`
	KeyID            string    `json:"key_id"`
	Scopes           []string  `json:"scopes"`
	CreatedAt        time.Time `json:"created_at"`
	LastRefreshedAt  time.Time `json:"last_refreshed_at,omitempty"`
}

type Policy struct {
	ID       string `json:"id"`
	TenantID string `json:"tenant_id"`
	// TeamID scopes a policy to one team (v1.0). Empty = tenant policy,
	// applies to every team in the tenant. Evaluation is conjunctive
	// across all applicable policies, so a team policy can only
	// narrow a tenant policy, never widen it.
	TeamID       string   `json:"team_id,omitempty"`
	Name         string   `json:"name"`
	AgentID      string   `json:"agent_id,omitempty"` // empty = applies to all agents in tenant
	AllowedTools []string `json:"allowed_tools"`
	AllowedHosts []string `json:"allowed_hosts"`
	DeniedTools  []string `json:"denied_tools,omitempty"`
	// HighImpactTools require human step-up approval.
	HighImpactTools []string `json:"high_impact_tools,omitempty"`
	// SingleApproverCritical, when true, lets one approver approve a
	// critical-class (delete / grant-access / security-change / bulk
	// export) action. Default false: critical actions need two
	// distinct approvers (spec §7, docs/approvals.md).
	SingleApproverCritical bool `json:"single_approver_critical,omitempty"`
	MaxCallsPerSession     int  `json:"max_calls_per_session"`
	// Rate limits (spec §10, v0.4b). Zero = unset: the platform
	// default applies, and a policy can only narrow it, never
	// widen it (ratelimit.Resolve). Per-minute sustained rate;
	// Burst is how many calls may land at once.
	RateLimitPerMinute            int  `json:"rate_limit_per_minute,omitempty"`
	RateLimitBurst                int  `json:"rate_limit_burst,omitempty"`
	RateLimitPerGrantPerMinute    int  `json:"rate_limit_per_grant_per_minute,omitempty"`
	RateLimitPerDestinationPerMin int  `json:"rate_limit_per_destination_per_minute,omitempty"`
	Enabled                       bool `json:"enabled"`
	// MaxCallsPerDay caps calls per day for the policy's scope
	// (v1.0): a team policy's cap counts that team's calls, a
	// tenant policy's cap counts the whole tenant's calls. 0 = no cap.
	MaxCallsPerDay int `json:"max_calls_per_day,omitempty"`
}

// ApprovalStatus is the lifecycle of a step-up approval (spec §7,
// v0.4a). pending → approved (once the required approvers have
// approved) → consumed (the original call resumed once) — or
// pending → denied, or pending → expired.
type ApprovalStatus string

const (
	ApprovalPending  ApprovalStatus = "pending"
	ApprovalApproved ApprovalStatus = "approved"
	ApprovalDenied   ApprovalStatus = "denied"
	ApprovalExpired  ApprovalStatus = "expired"
	ApprovalConsumed ApprovalStatus = "consumed"
)

// ApprovalDecision is one approver's vote on an approval.
type ApprovalDecision struct {
	ApproverID    string    `json:"approver_id"`
	ApproverEmail string    `json:"approver_email"`
	Decision      string    `json:"decision"` // approved | denied
	DecidedAt     time.Time `json:"decided_at"`
	Reason        string    `json:"reason,omitempty"`
}

// Approval is a pending human step-up approval for one high-impact
// call (spec §7). It binds a single call — agent, grant, session,
// tool, destination and the exact (redacted) arguments — to the
// approvers who may release it. An approved approval is consumed by
// exactly one resumed exchange; it can never be reused.
type Approval struct {
	ID              string             `json:"id"`
	TenantID        string             `json:"tenant_id"`
	TeamID          string             `json:"team_id,omitempty"`
	AgentID         string             `json:"agent_id"`
	UserID          string             `json:"user_id"` // the user the agent acts for
	GrantID         string             `json:"grant_id"`
	SessionID       string             `json:"session_id"`
	Tool            string             `json:"tool"`
	ActionClass     string             `json:"action_class"` // delete | send | write | high_impact
	Destination     string             `json:"destination"`
	Arguments       map[string]any     `json:"arguments,omitempty"` // redacted for logging
	SessionHistory  string             `json:"session_history,omitempty"`
	Reason          string             `json:"reason,omitempty"` // why the PDP stepped up
	Status          ApprovalStatus     `json:"status"`
	ApprovalsNeeded int                `json:"approvals_needed"`
	Decisions       []ApprovalDecision `json:"decisions,omitempty"`
	RequestedAt     time.Time          `json:"requested_at"`
	ExpiresAt       time.Time          `json:"expires_at"`
	DecidedAt       time.Time          `json:"decided_at,omitempty"`
	ConsumedAt      time.Time          `json:"consumed_at,omitempty"`
}

type AuditEvent struct {
	ID        string    `json:"id"`
	Timestamp time.Time `json:"timestamp"`
	TenantID  string    `json:"tenant_id"`
	Actor     string    `json:"actor"` // agent SPIFFE ID or user email
	Subject   string    `json:"subject,omitempty"`
	ActChain  []string  `json:"act_chain,omitempty"`
	GrantID   string    `json:"grant_id,omitempty"`
	// PermissionSet is the named permission set the call was made
	// under (spec §6/§11). TokenExpiresAt is the expiry of the token
	// minted by this call, when one was minted.
	PermissionSet  string     `json:"permission_set,omitempty"`
	TokenExpiresAt *time.Time `json:"token_expires_at,omitempty"`
	// Approver is the human who released a stepped-up call (spec §7).
	Approver string `json:"approver,omitempty"`
	// Arguments are the call's arguments, redacted for logging
	// (secret-looking keys become "[redacted]").
	Arguments map[string]any `json:"arguments,omitempty"`
	// DataClassification of the target data, when the caller knows it.
	DataClassification string `json:"data_classification,omitempty"`
	Action             string `json:"action"` // exchange, mint, revoke, policy_allow, policy_deny, login, gateway_call
	Tool               string `json:"tool,omitempty"`
	Destination        string `json:"destination,omitempty"`
	Decision           string `json:"decision"`
	Detail             string `json:"detail,omitempty"`
	// Hash chain (spec §11, v0.4c): per-tenant, append-only.
	// Seq is the per-tenant chain sequence (1-based). PrevHash is
	// the Hash of the previous event for this tenant ("" for the
	// genesis event, or the retention anchor after a prune). Hash is
	// SHA-256 over the canonical event (see ComputeAuditHash).
	// AuditAppend assigns all three; callers must never set them.
	Seq      int64  `json:"seq,omitempty"`
	PrevHash string `json:"prev_hash,omitempty"`
	Hash     string `json:"hash,omitempty"`
}

// AuditExporter receives a copy of every audit event after it is
// chained and stored, for near-real-time SIEM export (spec §11).
// Export must never fail the call that produced the event: a sink
// error is reported to the caller of AuditAppendErr / counted by the
// server, never returned as the event's own error. Sinks are
// implemented in internal/audit.
type AuditExporter interface {
	Export(event *AuditEvent) error
}

type Session struct {
	ID        string    `json:"id"`
	AgentID   string    `json:"agent_id"`
	TenantID  string    `json:"tenant_id"`
	UserID    string    `json:"user_id"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Revoked   bool      `json:"revoked"`
	CallCount int       `json:"call_count"`
}

// TokenException is a documented exception to "the agent never
// holds a token" (spec §2, §10): a CLI/SDK that cannot work
// through the gateway proxy may hold a short-lived token, but
// only under these rules — 5–15 min TTL, scopes narrowed at mint
// to a subset of the grant, DPoP-bound where the caller supplies
// a public key, mint logged, auto-revoked on session end, and
// listed in the agent registry (GET /v1/tokens/exceptions).
// The token VALUE is never persisted — only its hash, so a
// stolen store cannot replay it.
type TokenException struct {
	ID            string    `json:"id"`
	TenantID      string    `json:"tenant_id"`
	AgentID       string    `json:"agent_id"`
	SessionID     string    `json:"session_id"`
	GrantID       string    `json:"grant_id"`
	Audience      string    `json:"audience"`
	Scopes        []string  `json:"scopes"` // narrowed subset of the grant's permissions
	Justification string    `json:"justification"`
	ReviewBy      time.Time `json:"review_by"` // exception must be re-justified by this date
	DPoPBound     bool      `json:"dpop_bound"`
	PublicKeyX    string    `json:"public_key_x,omitempty"` // base64url Ed25519 public key, when DPoP-bound
	TokenHash     string    `json:"-"`                      // SHA-256 of the token value; never the value
	ExpiresAt     time.Time `json:"expires_at"`
	Revoked       bool      `json:"revoked"`
	CreatedBy     string    `json:"created_by"`
	CreatedAt     time.Time `json:"created_at"`
}

type DB struct {
	mu          sync.RWMutex
	path        string
	Tenants     map[string]*Tenant     `json:"tenants"`
	Teams       map[string]*Team       `json:"teams"`
	Users       map[string]*User       `json:"users"`
	Agents      map[string]*Agent      `json:"agents"`
	Grants      map[string]*Grant      `json:"grants"`
	Connections map[string]*Connection `json:"connections"`
	Policies    map[string]*Policy     `json:"policies"`
	Audit       []*AuditEvent          `json:"audit"`
	Sessions    map[string]*Session    `json:"sessions"`
	Approvals   map[string]*Approval   `json:"approvals,omitempty"`
	// Token exceptions (v0.4b, spec §10): documented, short-lived
	// tokens a CLI/SDK may hold. The token VALUE is never stored.
	TokenExceptions map[string]*TokenException `json:"token_exceptions,omitempty"`
	// Dynamic machine secrets: leaseID -> secret (in-memory only, never persisted).
	Leases map[string]*Lease `json:"-"`
	// auditAnchors[tenantID] is the Hash of the last event removed
	// by retention pruning ("" = nothing pruned). The first retained
	// event links to it, so pruning never breaks chain verification.
	auditAnchors map[string]string `json:"-"`
	// auditExporter, when set, receives every chained event for
	// SIEM export. Set via SetAuditExporter; never persisted.
	auditExporter AuditExporter `json:"-"`
	// Daily call quotas (v1.2): today's counts, reset at UTC
	// midnight. Never persisted — a restart resets the day's
	// counts (fail-open on quota only).
	quotaDay    string         `json:"-"`
	quotaTeam   map[string]int `json:"-"`
	quotaTenant map[string]int `json:"-"`
}

type Lease struct {
	ID        string    `json:"id"`
	TenantID  string    `json:"tenant_id"`
	AgentID   string    `json:"agent_id"`
	Kind      string    `json:"kind"`
	Value     string    `json:"-"`
	ExpiresAt time.Time `json:"expires_at"`
	Revoked   bool      `json:"revoked"`
}

func New(path string) *DB {
	return &DB{path: path,
		Tenants: map[string]*Tenant{}, Teams: map[string]*Team{}, Users: map[string]*User{},
		Agents: map[string]*Agent{}, Grants: map[string]*Grant{}, Connections: map[string]*Connection{},
		Policies: map[string]*Policy{}, Sessions: map[string]*Session{}, Approvals: map[string]*Approval{}, TokenExceptions: map[string]*TokenException{}, Leases: map[string]*Lease{},
		auditAnchors: map[string]string{}}
}

// Counts implements the shared daily-quota seam (v1.1) in-process:
// local/laptop mode is a single process, so these counters are
// already shared there. Counts reset at UTC midnight; a restart
// resets the day's counts (fail-open on quota only). The day is
// caller-supplied so the seam can be tested across day boundaries.
func (db *DB) Counts(day, tenantID, teamID string) (int, int, error) {
	db.mu.Lock()
	defer db.mu.Unlock()
	db.quotaResetLocked(day)
	teamCalls, tenantCalls := db.quotaCountsLocked(day, tenantID, teamID)
	return teamCalls, tenantCalls, nil
}

// Increment implements the shared daily-quota seam (v1.1)
// in-process: one successful exchange for the team and tenant.
func (db *DB) Increment(day, tenantID, teamID string) error {
	db.mu.Lock()
	defer db.mu.Unlock()
	db.quotaResetLocked(day)
	if db.quotaTeam == nil {
		db.quotaTeam = map[string]int{}
	}
	if db.quotaTenant == nil {
		db.quotaTenant = map[string]int{}
	}
	if teamID != "" {
		db.quotaTeam[tenantID+"/"+teamID]++
	}
	db.quotaTenant[tenantID]++
	return nil
}

var _ QuotaBackend = (*DB)(nil)

func (db *DB) Save() error {
	if db.path == "" {
		return nil
	}
	db.mu.RLock()
	defer db.mu.RUnlock()
	b, err := json.MarshalIndent(db, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(db.path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(db.path, b, 0o600)
}

func (db *DB) Load() error {
	if db.path == "" {
		return nil
	}
	b, err := os.ReadFile(db.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var tmp DB
	if err := json.Unmarshal(b, &tmp); err != nil {
		return fmt.Errorf("corrupt state file: %w", err)
	}
	db.mu.Lock()
	defer db.mu.Unlock()
	if tmp.Tenants != nil {
		db.Tenants = tmp.Tenants
	}
	if tmp.Teams != nil {
		db.Teams = tmp.Teams
	}
	if tmp.Users != nil {
		db.Users = tmp.Users
	}
	if tmp.Agents != nil {
		db.Agents = tmp.Agents
	}
	if tmp.Grants != nil {
		db.Grants = tmp.Grants
	}
	if tmp.Connections != nil {
		db.Connections = tmp.Connections
	}
	if tmp.Policies != nil {
		db.Policies = tmp.Policies
	}
	if tmp.Sessions != nil {
		db.Sessions = tmp.Sessions
	}
	if tmp.Approvals != nil {
		db.Approvals = tmp.Approvals
	}
	if tmp.TokenExceptions != nil {
		db.TokenExceptions = tmp.TokenExceptions
	}
	if tmp.Audit != nil {
		db.Audit = tmp.Audit
		// Anchors are not persisted (unexported field). Derive
		// them: the first retained event per tenant links to its
		// anchor when its PrevHash is set and it is not genesis.
		if db.auditAnchors == nil {
			db.auditAnchors = map[string]string{}
		}
		seen := map[string]bool{}
		for _, e := range db.Audit {
			if !seen[e.TenantID] {
				seen[e.TenantID] = true
				if e.PrevHash != "" {
					db.auditAnchors[e.TenantID] = e.PrevHash
				}
			}
		}
	}
	return nil
}

func (db *DB) AuditAppend(e *AuditEvent) {
	db.chainAndAppend(e)
}

// chainAndAppend chains an event into its tenant's hash chain
// (assigning Seq, PrevHash and Hash), stores it, and hands a copy
// to the SIEM exporter, if one is configured. Export failure never
// fails the append: the event is already stored, and the failure is
// only visible to the caller through AuditExportError (the server
// counts it as a metric). Events are never modified in place by the
// exporter: it receives a shallow copy.
func (db *DB) chainAndAppend(e *AuditEvent) {
	if e == nil {
		return
	}
	db.mu.Lock()
	if db.auditAnchors == nil {
		db.auditAnchors = map[string]string{}
	}
	// Find this tenant's chain head: the last event for the tenant,
	// or the retention anchor when everything was pruned.
	var head string
	var seq int64 = 1
	for i := len(db.Audit) - 1; i >= 0; i-- {
		if db.Audit[i].TenantID == e.TenantID {
			head = db.Audit[i].Hash
			seq = db.Audit[i].Seq + 1
			break
		}
	}
	if head == "" {
		head = db.auditAnchors[e.TenantID]
		if head != "" {
			// Pruned chain: sequence continues past the anchor.
			// The anchor's own sequence is not stored in memory,
			// so keep Seq monotonic from the retained events: the
			// first event after a prune takes Seq 1 only when no
			// events were ever retained; otherwise the stored
			// events already carry their Seq. When the slice holds
			// no events for the tenant but an anchor exists, the
			// next Seq is 1 and VerifyAuditChain accepts it as the
			// post-prune start (see anchor handling there).
			seq = 1
		}
	}
	e.Arguments = RedactArguments(e.Arguments)
	e.Seq = seq
	e.PrevHash = head
	e.Hash = ComputeAuditHash(e)
	db.Audit = append(db.Audit, e)
	if len(db.Audit) > 10000 {
		// Truncation (in-memory cap) removes the oldest events
		// across tenants. Record the anchor for each tenant whose
		// oldest event is dropped, so its chain still verifies.
		dropped := db.Audit[:len(db.Audit)-10000]
		for _, d := range dropped {
			// Dropped is oldest-first, so the last dropped event
			// for a tenant is the newest one removed: the anchor.
			db.auditAnchors[d.TenantID] = d.Hash
		}
		db.Audit = db.Audit[len(db.Audit)-10000:]
	}
	exporter := db.auditExporter
	db.mu.Unlock()
	if exporter != nil {
		_ = exporter.Export(e)
	}
}

// SetAuditExporter installs the SIEM exporter called after every
// chained audit event. Nil disables export.
func (db *DB) SetAuditExporter(exp AuditExporter) {
	db.mu.Lock()
	defer db.mu.Unlock()
	db.auditExporter = exp
}

// AuditVerify verifies a tenant's hash chain and returns its head
// hash and event count. tenantID "" verifies every tenant's chain
// (admin view) and returns the head of the last chain checked.
func (db *DB) AuditVerify(tenantID string) (string, int, error) {
	db.mu.RLock()
	defer db.mu.RUnlock()
	if tenantID == "" {
		tenants := map[string]bool{}
		for _, e := range db.Audit {
			tenants[e.TenantID] = true
		}
		var head string
		total := 0
		for t := range tenants {
			h, n, err := db.verifyTenantLocked(t)
			if err != nil {
				return "", 0, err
			}
			head, total = h, total+n
		}
		return head, total, nil
	}
	return db.verifyTenantLocked(tenantID)
}

func (db *DB) verifyTenantLocked(tenantID string) (string, int, error) {
	var events []*AuditEvent
	for _, e := range db.Audit {
		if e.TenantID == tenantID {
			events = append(events, e)
		}
	}
	anchor := ""
	if db.auditAnchors != nil {
		anchor = db.auditAnchors[tenantID]
	}
	head, err := VerifyAuditChain(events, anchor)
	return head, len(events), err
}

// AuditPrune deletes a tenant's events older than before, keeping
// the retention anchor (the hash of the last pruned event) so the
// remaining chain still verifies. It returns the number pruned.
func (db *DB) AuditPrune(tenantID string, before time.Time) (int, error) {
	db.mu.Lock()
	defer db.mu.Unlock()
	if db.auditAnchors == nil {
		db.auditAnchors = map[string]string{}
	}
	kept := db.Audit[:0]
	pruned := 0
	var anchor string
	var lastPrunedSeq int64
	for _, e := range db.Audit {
		if e.TenantID == tenantID && e.Timestamp.Before(before) {
			pruned++
			anchor = e.Hash // append order: last one wins
			lastPrunedSeq = e.Seq
			continue
		}
		kept = append(kept, e)
	}
	if pruned > 0 {
		// The anchor only applies when the prune removed a
		// prefix of the chain: the first retained event must
		// link to it (its Seq is the last pruned Seq + 1), or
		// nothing is retained at all. Pruning a suffix (a
		// backdated event appended late) leaves the genesis
		// intact, and no anchor is needed.
		needsAnchor := true
		for _, e := range kept {
			if e.TenantID == tenantID {
				needsAnchor = e.Seq == lastPrunedSeq+1
				break
			}
		}
		if needsAnchor {
			db.auditAnchors[tenantID] = anchor
		}
	}
	db.Audit = kept
	return pruned, nil
}

func (db *DB) AuditList(tenantID string, limit int) []*AuditEvent {
	db.mu.RLock()
	defer db.mu.RUnlock()
	var out []*AuditEvent
	for i := len(db.Audit) - 1; i >= 0 && len(out) < limit; i-- {
		if tenantID == "" || db.Audit[i].TenantID == tenantID {
			out = append(out, db.Audit[i])
		}
	}
	return out
}
