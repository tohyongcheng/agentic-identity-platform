// Package store: Store is the persistence seam (v0.2).
//
// The in-memory DB (store.go) and the Postgres store (postgres.go) both
// implement Store. The API server, broker and auth code depend only on
// Store, never on a concrete backend, so the backend is chosen at
// startup: in-memory (default, local/laptop mode) or Postgres
// (DATABASE_URL set, server mode). Writes through Store are durable
// immediately for Postgres (each Put is an upsert); for the file DB
// they are flushed by DB.Save().
package store

import "time"

// Store is the full persistence interface for the platform. List
// methods return results sorted by ID for determinism. A tenantID of
// "" means "all tenants" (admin / cross-tenant lookup paths only —
// callers must still enforce tenant isolation, as the API does).
type Store interface {
	PutTenant(*Tenant) error
	Tenant(id string) (*Tenant, bool)
	ListTenants() []*Tenant

	PutTeam(*Team) error
	Team(id string) (*Team, bool)
	ListTeams(tenantID string) []*Team

	PutUser(*User) error
	User(id string) (*User, bool)
	UserByEmail(tenantID, email string) (*User, bool)
	UserBySubject(tenantID, subject string) (*User, bool)
	ListUsers(tenantID string) []*User

	PutAgent(*Agent) error
	Agent(id string) (*Agent, bool)
	ListAgents(tenantID string) []*Agent

	PutGrant(*Grant) error
	Grant(id string) (*Grant, bool)
	ListGrants(tenantID string) []*Grant
	GrantsByAgent(agentID string) []*Grant

	PutConnection(*Connection) error
	Connection(id string) (*Connection, bool)
	ListConnections(tenantID string) []*Connection

	PutPolicy(*Policy) error
	Policy(id string) (*Policy, bool)
	ListPolicies(tenantID string) []*Policy

	// Step-up approvals (v0.4a, spec §7).
	PutApproval(*Approval) error
	Approval(id string) (*Approval, bool)
	ListApprovals(tenantID string) []*Approval

	// Token exceptions (v0.4b, spec §10): documented short-lived
	// tokens a CLI/SDK may hold. Values are never stored.
	PutTokenException(*TokenException) error
	TokenException(id string) (*TokenException, bool)
	ListTokenExceptions(tenantID string) []*TokenException

	PutSession(*Session) error
	Session(id string) (*Session, bool)
	ListSessions(tenantID string) []*Session // v1.0: sessions resource

	PutLease(*Lease) error
	Lease(id string) (*Lease, bool)

	// Daily call quotas (v1.2, spec §7): successful exchanges per
	// (tenant, team) and per tenant, reset at UTC midnight.
	// QuotaCounts is the read path for the PDP pre-check.
	QuotaCounts(tenantID, teamID string) (teamCalls, tenantCalls int)
	// QuotaReserve atomically reserves one call against the daily
	// caps in a single statement (Postgres) or under one lock
	// (in-memory). teamCap/tenantCap <= 0 means unlimited for that
	// scope. It returns ok=false when a cap is already reached, in
	// which case nothing was reserved. The returned counts are the
	// post-reserve counts when ok is true. A reserve must be
	// released with QuotaRelease if the exchange then fails to
	// mint, so a failed mint never consumes quota.
	QuotaReserve(tenantID, teamID string, teamCap, tenantCap int) (teamCalls, tenantCalls int, ok bool, err error)
	// QuotaRelease undoes one reservation (mint failure after a
	// reserve). It never drives a count below zero.
	QuotaRelease(tenantID, teamID string)

	AuditAppend(*AuditEvent)
	AuditList(tenantID string, limit int) []*AuditEvent

	// AuditVerify verifies a tenant's hash chain ("" = all tenants)
	// and returns its head hash and event count. A tampered,
	// reordered or dropped event is an error.
	AuditVerify(tenantID string) (head string, count int, err error)
	// AuditPrune deletes a tenant's events older than before,
	// keeping the retention anchor so the remaining chain still
	// verifies. It returns the number pruned.
	AuditPrune(tenantID string, before time.Time) (int, error)
	// SetAuditExporter installs the SIEM exporter called after
	// every chained audit event (nil disables export).
	SetAuditExporter(AuditExporter)

	// Save persists pending state (file DB). Postgres writes are
	// immediate, so its Save is a no-op. Load loads persisted state
	// (file DB) or is a no-op for Postgres.
	Save() error
	Load() error
}

// Compile-time check: the in-memory DB implements Store.
var _ Store = (*DB)(nil)
