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
	ID           string    `json:"id"`
	TenantID     string    `json:"tenant_id"`
	TeamID       string    `json:"team_id"`
	Name         string    `json:"name"`
	SPIFFEID     string    `json:"spiffe_id"`
	OwnerUserID  string    `json:"owner_user_id"`
	Capabilities []string  `json:"capabilities"`
	Suspended    bool      `json:"suspended"`
	CreatedAt    time.Time `json:"created_at"`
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
	ID           string   `json:"id"`
	TenantID     string   `json:"tenant_id"`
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
	ID          string    `json:"id"`
	Timestamp   time.Time `json:"timestamp"`
	TenantID    string    `json:"tenant_id"`
	Actor       string    `json:"actor"` // agent SPIFFE ID or user email
	Subject     string    `json:"subject,omitempty"`
	ActChain    []string  `json:"act_chain,omitempty"`
	GrantID     string    `json:"grant_id,omitempty"`
	Action      string    `json:"action"` // exchange, mint, revoke, policy_allow, policy_deny, login, gateway_call
	Tool        string    `json:"tool,omitempty"`
	Destination string    `json:"destination,omitempty"`
	Decision    string    `json:"decision"`
	Detail      string    `json:"detail,omitempty"`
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
		Policies: map[string]*Policy{}, Sessions: map[string]*Session{}, Approvals: map[string]*Approval{}, TokenExceptions: map[string]*TokenException{}, Leases: map[string]*Lease{}}
}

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
	}
	return nil
}

func (db *DB) AuditAppend(e *AuditEvent) {
	db.mu.Lock()
	defer db.mu.Unlock()
	db.Audit = append(db.Audit, e)
	if len(db.Audit) > 10000 {
		db.Audit = db.Audit[len(db.Audit)-10000:]
	}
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
