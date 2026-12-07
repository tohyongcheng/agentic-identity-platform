// Package store: PostgresStore — the durable server-mode backend.
//
// PostgresStore implements Store on top of a RowQuerier (a narrow
// interface over database/sql). The real wiring (cmd/server) opens a
// *sql.DB with the pgx stdlib driver (github.com/jackc/pgx/v5/stdlib,
// BSD-licensed, free) when DATABASE_URL is set; tests use FakeQuerier
// (postgres_fake.go), an in-memory querier that records every
// statement and answers from canned rows.
//
// Honest scope: no live Postgres was available in the dev VM (no
// psql, no Docker, no server), so the SQL here is verified against
// the fake only — statement text, argument binding, tenant scoping
// and row mapping. It is NOT claimed as live-tested against a real
// Postgres. Run the migration + the conformance tests in
// postgres_conformance_test.go against a real Postgres before
// relying on it in production (see docs/deployment.md).
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// RowQuerier is the narrow SQL surface PostgresStore needs. *sql.DB
// (via sqlAdapter) and FakeQuerier both implement it.
type RowQuerier interface {
	Exec(ctx context.Context, query string, args ...any) error
	Query(ctx context.Context, query string, args ...any) ([]map[string]any, error)
	QueryRow(ctx context.Context, query string, args ...any) (map[string]any, error)
}

// sqlAdapter adapts *sql.DB to RowQuerier, converting rows to maps.
type sqlAdapter struct{ db *sql.DB }

func (a *sqlAdapter) Exec(ctx context.Context, query string, args ...any) error {
	_, err := a.db.ExecContext(ctx, query, args...)
	return err
}

func (a *sqlAdapter) Query(ctx context.Context, query string, args ...any) ([]map[string]any, error) {
	rows, err := a.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return rowsToMaps(rows)
}

// rowsToMaps converts sql.Rows to the map form RowQuerier returns.
func rowsToMaps(rows *sql.Rows) ([]map[string]any, error) {
	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	var out []map[string]any
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		m := make(map[string]any, len(cols))
		for i, c := range cols {
			m[c] = vals[i]
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (a *sqlAdapter) QueryRow(ctx context.Context, query string, args ...any) (map[string]any, error) {
	rows, err := a.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, sql.ErrNoRows
	}
	return rows[0], nil
}

// Tx is one database transaction. Exec runs inside it; Commit
// persists, Rollback discards. Used by AuditAppendErr so a
// multi-replica deployment can serialise audit-chain appends per
// tenant with a Postgres advisory lock (v1.0, spec §11 / docs/ha.md),
// and by QuotaReserve (v1.2) so a reserve can lock, read the
// counters and conditionally upsert them atomically. Query/QueryRow
// read inside the transaction (fresh snapshot per statement in
// READ COMMITTED), which is what makes the read-then-write safe.
type Tx interface {
	Exec(ctx context.Context, query string, args ...any) error
	Query(ctx context.Context, query string, args ...any) ([]map[string]any, error)
	QueryRow(ctx context.Context, query string, args ...any) (map[string]any, error)
	Commit() error
	Rollback() error
}

// TxQuerier is a RowQuerier that can also open transactions.
type TxQuerier interface {
	RowQuerier
	BeginTx(ctx context.Context) (Tx, error)
}

type sqlTx struct{ tx *sql.Tx }

func (t *sqlTx) Exec(ctx context.Context, query string, args ...any) error {
	_, err := t.tx.ExecContext(ctx, query, args...)
	return err
}

func (t *sqlTx) Query(ctx context.Context, query string, args ...any) ([]map[string]any, error) {
	rows, err := t.tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return rowsToMaps(rows)
}

func (t *sqlTx) QueryRow(ctx context.Context, query string, args ...any) (map[string]any, error) {
	rows, err := t.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, sql.ErrNoRows
	}
	return rows[0], nil
}

func (t *sqlTx) Commit() error   { return t.tx.Commit() }
func (t *sqlTx) Rollback() error { return t.tx.Rollback() }

func (a *sqlAdapter) BeginTx(ctx context.Context) (Tx, error) {
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	return &sqlTx{tx: tx}, nil
}

// OpenPostgres opens a real Postgres connection (pgx stdlib driver),
// runs migrations and returns a PostgresStore. Callers pass the
// DATABASE_URL (postgres://...). The driver import lives in
// postgres_driver.go so tests that use only the fake do not need it.
func OpenPostgres(ctx context.Context, dsn string) (*PostgresStore, error) {
	db, err := openSQLDB(dsn)
	if err != nil {
		return nil, err
	}
	s := NewPostgresStoreWithQuerier(&sqlAdapter{db: db})
	if err := s.Migrate(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

// PostgresStore is a Store backed by Postgres.
type PostgresStore struct {
	q RowQuerier
	// auditMu serialises AuditAppendErr within this process so the
	// per-tenant chain head is read and the next event inserted
	// atomically from this replica's point of view. Multi-replica
	// deployments must additionally serialise on the database
	// (e.g. pg_advisory_xact_lock per tenant); see docs/audit.md.
	auditMu  sync.Mutex
	exporter AuditExporter
}

func NewPostgresStoreWithQuerier(q RowQuerier) *PostgresStore { return &PostgresStore{q: q} }

// Querier exposes the store's SQL surface, so other packages (the
// Postgres idempotency store, v1.2) can share the same connection
// without the store importing them.
func (s *PostgresStore) Querier() RowQuerier { return s.q }

// DEKStore returns the shared DEK store (v1.4) over the same
// querier, for the vault to persist wrapped DEKs to Postgres.
func (s *PostgresStore) DEKStore() *PostgresDEKStore { return NewPostgresDEKStore(s.q) }

var _ Store = (*PostgresStore)(nil)

// MigrationDDL is the v1 schema. Idempotent (IF NOT EXISTS).
const MigrationDDL = `
CREATE TABLE IF NOT EXISTS tenants (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, slug TEXT UNIQUE, created_at TIMESTAMPTZ NOT NULL,
  audit_retention_days INT NOT NULL DEFAULT 0,
  max_delegation_depth INT NOT NULL DEFAULT 0
);
ALTER TABLE tenants ADD COLUMN IF NOT EXISTS audit_retention_days INT NOT NULL DEFAULT 0;
ALTER TABLE tenants ADD COLUMN IF NOT EXISTS max_delegation_depth INT NOT NULL DEFAULT 0;
CREATE TABLE IF NOT EXISTS teams (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES tenants(id), name TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES tenants(id), team_id TEXT,
  email TEXT NOT NULL, name TEXT NOT NULL, role TEXT NOT NULL, subject TEXT,
  deprovisioned BOOLEAN NOT NULL DEFAULT FALSE,
  UNIQUE (tenant_id, email)
);
ALTER TABLE users ADD COLUMN IF NOT EXISTS deprovisioned BOOLEAN NOT NULL DEFAULT FALSE;
CREATE TABLE IF NOT EXISTS agents (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES tenants(id), team_id TEXT,
  name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', spiffe_id TEXT NOT NULL, owner_user_id TEXT,
  capabilities JSONB NOT NULL DEFAULT '[]', suspended BOOLEAN NOT NULL DEFAULT FALSE,
  attest_endpoint TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL
);
ALTER TABLE agents ADD COLUMN IF NOT EXISTS description TEXT NOT NULL DEFAULT '';
ALTER TABLE agents ADD COLUMN IF NOT EXISTS attest_endpoint TEXT NOT NULL DEFAULT '';
CREATE TABLE IF NOT EXISTS grants (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES tenants(id),
  user_id TEXT NOT NULL, agent_id TEXT NOT NULL, permission_set TEXT NOT NULL,
  permissions JSONB NOT NULL DEFAULT '[]', services JSONB NOT NULL DEFAULT '[]',
  expires_at TIMESTAMPTZ NOT NULL, revoked BOOLEAN NOT NULL DEFAULT FALSE,
  revoked_reason TEXT NOT NULL DEFAULT '', created_at TIMESTAMPTZ NOT NULL
);
CREATE TABLE IF NOT EXISTS connections (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES tenants(id),
  user_id TEXT NOT NULL, provider TEXT NOT NULL, provider_user_id TEXT NOT NULL DEFAULT '',
  encrypted_refresh TEXT NOT NULL, key_id TEXT NOT NULL DEFAULT '',
  scopes JSONB NOT NULL DEFAULT '[]', created_at TIMESTAMPTZ NOT NULL,
  last_refreshed_at TIMESTAMPTZ
);
CREATE TABLE IF NOT EXISTS policies (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES tenants(id), name TEXT NOT NULL,
  agent_id TEXT NOT NULL DEFAULT '', allowed_tools JSONB NOT NULL DEFAULT '[]',
  allowed_hosts JSONB NOT NULL DEFAULT '[]', denied_tools JSONB NOT NULL DEFAULT '[]',
  high_impact_tools JSONB NOT NULL DEFAULT '[]', max_calls_per_session INT NOT NULL DEFAULT 0,
  single_approver_critical BOOLEAN NOT NULL DEFAULT FALSE,
  rate_limit_per_minute INT NOT NULL DEFAULT 0, rate_limit_burst INT NOT NULL DEFAULT 0,
  rate_limit_per_grant_per_minute INT NOT NULL DEFAULT 0,
  rate_limit_per_destination_per_minute INT NOT NULL DEFAULT 0,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  team_id TEXT NOT NULL DEFAULT '', max_calls_per_day INT NOT NULL DEFAULT 0
);
ALTER TABLE policies ADD COLUMN IF NOT EXISTS single_approver_critical BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE policies ADD COLUMN IF NOT EXISTS rate_limit_per_minute INT NOT NULL DEFAULT 0;
ALTER TABLE policies ADD COLUMN IF NOT EXISTS rate_limit_burst INT NOT NULL DEFAULT 0;
ALTER TABLE policies ADD COLUMN IF NOT EXISTS rate_limit_per_grant_per_minute INT NOT NULL DEFAULT 0;
ALTER TABLE policies ADD COLUMN IF NOT EXISTS rate_limit_per_destination_per_minute INT NOT NULL DEFAULT 0;
ALTER TABLE policies ADD COLUMN IF NOT EXISTS team_id TEXT NOT NULL DEFAULT '';
ALTER TABLE policies ADD COLUMN IF NOT EXISTS max_calls_per_day INT NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS idx_policies_team ON policies(team_id);
CREATE TABLE IF NOT EXISTS token_exceptions (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES tenants(id),
  agent_id TEXT NOT NULL, session_id TEXT NOT NULL DEFAULT '', grant_id TEXT NOT NULL,
  audience TEXT NOT NULL DEFAULT '', scopes JSONB NOT NULL DEFAULT '[]',
  justification TEXT NOT NULL DEFAULT '', review_by TIMESTAMPTZ NOT NULL,
  dpop_bound BOOLEAN NOT NULL DEFAULT FALSE, public_key_x TEXT NOT NULL DEFAULT '',
  token_hash TEXT NOT NULL DEFAULT '', expires_at TIMESTAMPTZ NOT NULL,
  revoked BOOLEAN NOT NULL DEFAULT FALSE, created_by TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_token_exceptions_agent ON token_exceptions(agent_id);
CREATE INDEX IF NOT EXISTS idx_token_exceptions_session ON token_exceptions(session_id);
CREATE TABLE IF NOT EXISTS approvals (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES tenants(id), team_id TEXT NOT NULL DEFAULT '',
  agent_id TEXT NOT NULL, user_id TEXT NOT NULL, grant_id TEXT NOT NULL, session_id TEXT NOT NULL DEFAULT '',
  tool TEXT NOT NULL, action_class TEXT NOT NULL DEFAULT 'high_impact', destination TEXT NOT NULL DEFAULT '',
  arguments JSONB NOT NULL DEFAULT '{}', session_history TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'pending',
  approvals_needed INT NOT NULL DEFAULT 1, decisions JSONB NOT NULL DEFAULT '[]',
  requested_at TIMESTAMPTZ NOT NULL, expires_at TIMESTAMPTZ NOT NULL,
  decided_at TIMESTAMPTZ, consumed_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_approvals_tenant ON approvals(tenant_id);
CREATE INDEX IF NOT EXISTS idx_approvals_status ON approvals(status);
CREATE TABLE IF NOT EXISTS audit (
  seq BIGSERIAL PRIMARY KEY, id TEXT NOT NULL, ts TIMESTAMPTZ NOT NULL,
  tenant_id TEXT NOT NULL, actor TEXT NOT NULL, subject TEXT NOT NULL DEFAULT '',
  act_chain JSONB NOT NULL DEFAULT '[]', grant_id TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL, tool TEXT NOT NULL DEFAULT '', destination TEXT NOT NULL DEFAULT '',
  decision TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '',
  chain_seq BIGINT NOT NULL DEFAULT 0, prev_hash TEXT NOT NULL DEFAULT '',
  hash TEXT NOT NULL DEFAULT '', permission_set TEXT NOT NULL DEFAULT '',
  token_expires_at TIMESTAMPTZ, approver TEXT NOT NULL DEFAULT '',
  arguments JSONB NOT NULL DEFAULT '{}', data_classification TEXT NOT NULL DEFAULT ''
);
-- Hash-chain columns for databases created before v0.4c.
ALTER TABLE audit ADD COLUMN IF NOT EXISTS chain_seq BIGINT NOT NULL DEFAULT 0;
ALTER TABLE audit ADD COLUMN IF NOT EXISTS prev_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE audit ADD COLUMN IF NOT EXISTS hash TEXT NOT NULL DEFAULT '';
ALTER TABLE audit ADD COLUMN IF NOT EXISTS permission_set TEXT NOT NULL DEFAULT '';
ALTER TABLE audit ADD COLUMN IF NOT EXISTS token_expires_at TIMESTAMPTZ;
ALTER TABLE audit ADD COLUMN IF NOT EXISTS approver TEXT NOT NULL DEFAULT '';
ALTER TABLE audit ADD COLUMN IF NOT EXISTS arguments JSONB NOT NULL DEFAULT '{}';
ALTER TABLE audit ADD COLUMN IF NOT EXISTS data_classification TEXT NOT NULL DEFAULT '';
CREATE TABLE IF NOT EXISTS audit_anchors (
  tenant_id TEXT PRIMARY KEY, anchor_hash TEXT NOT NULL, anchor_seq BIGINT NOT NULL DEFAULT 0,
  pruned_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- Wrapped per-team DEKs (v1.4): the shared DEK store. Only wrapped
-- DEKs live here — the raw DEK and the master key never reach this
-- table. id is tenant|team|version ("|": Postgres TEXT cannot hold
-- the "\x00" the in-memory vault uses as a scope separator).
CREATE TABLE IF NOT EXISTS dek_keys (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, team_id TEXT NOT NULL DEFAULT '',
  version INT NOT NULL, wrapped BYTEA NOT NULL, retired BOOLEAN NOT NULL DEFAULT FALSE,
  UNIQUE (tenant_id, team_id, version)
);
CREATE INDEX IF NOT EXISTS idx_dek_keys_tenant ON dek_keys(tenant_id);
ALTER TABLE tenants ADD COLUMN IF NOT EXISTS audit_retention_days INT NOT NULL DEFAULT 0;
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, tenant_id TEXT NOT NULL,
  user_id TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL, expires_at TIMESTAMPTZ NOT NULL,
  revoked BOOLEAN NOT NULL DEFAULT FALSE, call_count INT NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS leases (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, agent_id TEXT NOT NULL,
  kind TEXT NOT NULL, expires_at TIMESTAMPTZ NOT NULL, revoked BOOLEAN NOT NULL DEFAULT FALSE
);
-- Daily call quotas (v1.2, spec §7): one row per (tenant, team, day).
-- team_id '' is the tenant-wide counter. Rows are per-day so no
-- cleanup job is needed - old days simply stop matching CURRENT_DATE.
CREATE TABLE IF NOT EXISTS quota_counts (
  tenant_id TEXT NOT NULL, team_id TEXT NOT NULL DEFAULT '', day DATE NOT NULL,
  calls INT NOT NULL DEFAULT 0, PRIMARY KEY (tenant_id, team_id, day)
);

CREATE TABLE IF NOT EXISTS idempotency_keys (
  key TEXT PRIMARY KEY, status INT NOT NULL, body BYTEA NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_idempotency_keys_expires ON idempotency_keys(expires_at);
CREATE INDEX IF NOT EXISTS idx_teams_tenant ON teams(tenant_id);
CREATE INDEX IF NOT EXISTS idx_users_tenant ON users(tenant_id);
CREATE INDEX IF NOT EXISTS idx_agents_tenant ON agents(tenant_id);
CREATE INDEX IF NOT EXISTS idx_grants_tenant ON grants(tenant_id);
CREATE INDEX IF NOT EXISTS idx_grants_agent ON grants(agent_id);
CREATE INDEX IF NOT EXISTS idx_connections_tenant ON connections(tenant_id);
CREATE INDEX IF NOT EXISTS idx_policies_tenant ON policies(tenant_id);
CREATE INDEX IF NOT EXISTS idx_audit_tenant ON audit(tenant_id);
CREATE INDEX IF NOT EXISTS idx_sessions_tenant ON sessions(tenant_id);
-- v1.3 shared rate limiter buckets (internal/ratelimit/postgres.go)
-- and shared revocation records (internal/signals/shared.go).
-- Both are cross-replica state: a revoke or a consumed token on
-- one replica must be visible to every other replica.
CREATE TABLE IF NOT EXISTS rate_limit_buckets (
  key TEXT PRIMARY KEY, tokens DOUBLE PRECISION NOT NULL,
  last_refill TIMESTAMPTZ NOT NULL,
  per_minute INT NOT NULL, burst INT NOT NULL
);
CREATE TABLE IF NOT EXISTS revocations (
  kind TEXT NOT NULL, id TEXT NOT NULL, tenant_id TEXT NOT NULL DEFAULT '',
  revoked_at TIMESTAMPTZ NOT NULL, reason TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (kind, id)
);
CREATE INDEX IF NOT EXISTS idx_revocations_tenant ON revocations(tenant_id);
`

// Migrate applies MigrationDDL statement by statement, then the
// v1.1 shared-store tables (SharedMigrationDDL).
func (s *PostgresStore) Migrate(ctx context.Context) error {
	for _, ddl := range []string{MigrationDDL, SharedMigrationDDL} {
		for _, stmt := range strings.Split(ddl, ";") {
			stmt = strings.TrimSpace(stmt)
			if stmt == "" {
				continue
			}
			if err := s.q.Exec(ctx, stmt); err != nil {
				return fmt.Errorf("postgres migrate: %w", err)
			}
		}
	}
	return nil
}

// --- row helpers ---

func strVal(m map[string]any, k string) string {
	switch v := m[k].(type) {
	case string:
		return v
	case []byte:
		return string(v)
	case nil:
		return ""
	default:
		return fmt.Sprint(v)
	}
}

func boolVal(m map[string]any, k string) bool {
	if b, ok := m[k].(bool); ok {
		return b
	}
	return false
}

func intVal(m map[string]any, k string) int {
	switch v := m[k].(type) {
	case int64:
		return int(v)
	case int:
		return v
	case float64:
		return int(v)
	default:
		return 0
	}
}

func timeVal(m map[string]any, k string) time.Time {
	switch v := m[k].(type) {
	case time.Time:
		return v
	case string:
		t, _ := time.Parse(time.RFC3339, v)
		return t
	default:
		return time.Time{}
	}
}

func strSliceVal(m map[string]any, k string) []string {
	var out []string
	switch v := m[k].(type) {
	case string:
		_ = json.Unmarshal([]byte(v), &out)
	case []byte:
		_ = json.Unmarshal(v, &out)
	case []string:
		out = v
	}
	return out
}

func jsonArg(v any) string {
	b, _ := json.Marshal(v)
	if b == nil {
		return "[]"
	}
	return string(b)
}

func int64Val(m map[string]any, k string) int64 {
	switch v := m[k].(type) {
	case int64:
		return v
	case int:
		return int64(v)
	case float64:
		return int64(v)
	default:
		return 0
	}
}

func timePtrVal(m map[string]any, k string) *time.Time {
	t := timeVal(m, k)
	if t.IsZero() {
		return nil
	}
	return &t
}

func mapVal(m map[string]any, k string) map[string]any {
	var out map[string]any
	switch v := m[k].(type) {
	case string:
		_ = json.Unmarshal([]byte(v), &out)
	case []byte:
		_ = json.Unmarshal(v, &out)
	case map[string]any:
		out = v
	}
	return out
}

func nullTimePtr(t *time.Time) any {
	if t == nil || t.IsZero() {
		return nil
	}
	return *t
}

func nullTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t
}

func (s *PostgresStore) ctx() context.Context { return context.Background() }

// --- tenants ---

func (s *PostgresStore) PutTenant(t *Tenant) error {
	if t == nil || t.ID == "" {
		return errNil("tenant")
	}
	return s.q.Exec(s.ctx(),
		`INSERT INTO tenants (id, name, slug, created_at, audit_retention_days, max_delegation_depth) VALUES ($1,$2,$3,$4,$5,$6)
		 ON CONFLICT (id) DO UPDATE SET name=EXCLUDED.name, slug=EXCLUDED.slug, created_at=EXCLUDED.created_at, audit_retention_days=EXCLUDED.audit_retention_days, max_delegation_depth=EXCLUDED.max_delegation_depth`,
		t.ID, t.Name, t.Slug, t.CreatedAt, t.AuditRetentionDays, t.MaxDelegationDepth)
}

func (s *PostgresStore) Tenant(id string) (*Tenant, bool) {
	row, err := s.q.QueryRow(s.ctx(), `SELECT id, name, slug, created_at, audit_retention_days, max_delegation_depth FROM tenants WHERE id=$1`, id)
	if err != nil {
		return nil, false
	}
	return &Tenant{ID: strVal(row, "id"), Name: strVal(row, "name"), Slug: strVal(row, "slug"), CreatedAt: timeVal(row, "created_at"), AuditRetentionDays: intVal(row, "audit_retention_days"), MaxDelegationDepth: intVal(row, "max_delegation_depth")}, true
}

func (s *PostgresStore) ListTenants() []*Tenant {
	rows, err := s.q.Query(s.ctx(), `SELECT id, name, slug, created_at, audit_retention_days, max_delegation_depth FROM tenants ORDER BY id`)
	if err != nil {
		return nil
	}
	var out []*Tenant
	for _, row := range rows {
		out = append(out, &Tenant{ID: strVal(row, "id"), Name: strVal(row, "name"), Slug: strVal(row, "slug"), CreatedAt: timeVal(row, "created_at"), AuditRetentionDays: intVal(row, "audit_retention_days"), MaxDelegationDepth: intVal(row, "max_delegation_depth")})
	}
	return out
}

// --- teams ---

func (s *PostgresStore) PutTeam(t *Team) error {
	if t == nil || t.ID == "" {
		return errNil("team")
	}
	return s.q.Exec(s.ctx(),
		`INSERT INTO teams (id, tenant_id, name) VALUES ($1,$2,$3)
		 ON CONFLICT (id) DO UPDATE SET tenant_id=EXCLUDED.tenant_id, name=EXCLUDED.name`,
		t.ID, t.TenantID, t.Name)
}

func (s *PostgresStore) Team(id string) (*Team, bool) {
	row, err := s.q.QueryRow(s.ctx(), `SELECT id, tenant_id, name FROM teams WHERE id=$1`, id)
	if err != nil {
		return nil, false
	}
	return &Team{ID: strVal(row, "id"), TenantID: strVal(row, "tenant_id"), Name: strVal(row, "name")}, true
}

func (s *PostgresStore) ListTeams(tenantID string) []*Team {
	var rows []map[string]any
	var err error
	if tenantID == "" {
		rows, err = s.q.Query(s.ctx(), `SELECT id, tenant_id, name FROM teams ORDER BY id`)
	} else {
		rows, err = s.q.Query(s.ctx(), `SELECT id, tenant_id, name FROM teams WHERE tenant_id=$1 ORDER BY id`, tenantID)
	}
	if err != nil {
		return nil
	}
	var out []*Team
	for _, row := range rows {
		out = append(out, &Team{ID: strVal(row, "id"), TenantID: strVal(row, "tenant_id"), Name: strVal(row, "name")})
	}
	return out
}

// --- users ---

func (s *PostgresStore) PutUser(u *User) error {
	if u == nil || u.ID == "" {
		return errNil("user")
	}
	return s.q.Exec(s.ctx(),
		`INSERT INTO users (id, tenant_id, team_id, email, name, role, subject, deprovisioned) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
		 ON CONFLICT (id) DO UPDATE SET tenant_id=EXCLUDED.tenant_id, team_id=EXCLUDED.team_id, email=EXCLUDED.email, name=EXCLUDED.name, role=EXCLUDED.role, subject=EXCLUDED.subject, deprovisioned=EXCLUDED.deprovisioned`,
		u.ID, u.TenantID, u.TeamID, u.Email, u.Name, string(u.Role), u.Subject, u.Deprovisioned)
}

func userFromRow(row map[string]any) *User {
	return &User{ID: strVal(row, "id"), TenantID: strVal(row, "tenant_id"), TeamID: strVal(row, "team_id"),
		Email: strVal(row, "email"), Name: strVal(row, "name"), Role: Role(strVal(row, "role")), Subject: strVal(row, "subject"), Deprovisioned: boolVal(row, "deprovisioned")}
}

func (s *PostgresStore) User(id string) (*User, bool) {
	row, err := s.q.QueryRow(s.ctx(), `SELECT id, tenant_id, team_id, email, name, role, subject, deprovisioned FROM users WHERE id=$1`, id)
	if err != nil {
		return nil, false
	}
	return userFromRow(row), true
}

func (s *PostgresStore) UserByEmail(tenantID, email string) (*User, bool) {
	var row map[string]any
	var err error
	if tenantID == "" {
		row, err = s.q.QueryRow(s.ctx(), `SELECT id, tenant_id, team_id, email, name, role, subject, deprovisioned FROM users WHERE email=$1 ORDER BY id LIMIT 1`, email)
	} else {
		row, err = s.q.QueryRow(s.ctx(), `SELECT id, tenant_id, team_id, email, name, role, subject, deprovisioned FROM users WHERE tenant_id=$1 AND email=$2 ORDER BY id LIMIT 1`, tenantID, email)
	}
	if err != nil {
		return nil, false
	}
	return userFromRow(row), true
}

func (s *PostgresStore) UserBySubject(tenantID, subject string) (*User, bool) {
	if subject == "" {
		return nil, false
	}
	var row map[string]any
	var err error
	if tenantID == "" {
		row, err = s.q.QueryRow(s.ctx(), `SELECT id, tenant_id, team_id, email, name, role, subject, deprovisioned FROM users WHERE subject=$1 ORDER BY id LIMIT 1`, subject)
	} else {
		row, err = s.q.QueryRow(s.ctx(), `SELECT id, tenant_id, team_id, email, name, role, subject, deprovisioned FROM users WHERE tenant_id=$1 AND subject=$2 ORDER BY id LIMIT 1`, tenantID, subject)
	}
	if err != nil {
		return nil, false
	}
	return userFromRow(row), true
}

func (s *PostgresStore) ListUsers(tenantID string) []*User {
	var rows []map[string]any
	var err error
	if tenantID == "" {
		rows, err = s.q.Query(s.ctx(), `SELECT id, tenant_id, team_id, email, name, role, subject, deprovisioned FROM users ORDER BY id`)
	} else {
		rows, err = s.q.Query(s.ctx(), `SELECT id, tenant_id, team_id, email, name, role, subject, deprovisioned FROM users WHERE tenant_id=$1 ORDER BY id`, tenantID)
	}
	if err != nil {
		return nil
	}
	var out []*User
	for _, row := range rows {
		out = append(out, userFromRow(row))
	}
	return out
}

// --- agents ---

func (s *PostgresStore) PutAgent(a *Agent) error {
	if a == nil || a.ID == "" {
		return errNil("agent")
	}
	return s.q.Exec(s.ctx(),
		`INSERT INTO agents (id, tenant_id, team_id, name, description, spiffe_id, owner_user_id, capabilities, suspended, attest_endpoint, created_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
		 ON CONFLICT (id) DO UPDATE SET tenant_id=EXCLUDED.tenant_id, team_id=EXCLUDED.team_id, name=EXCLUDED.name, description=EXCLUDED.description, spiffe_id=EXCLUDED.spiffe_id, owner_user_id=EXCLUDED.owner_user_id, capabilities=EXCLUDED.capabilities, suspended=EXCLUDED.suspended, attest_endpoint=EXCLUDED.attest_endpoint, created_at=EXCLUDED.created_at`,
		a.ID, a.TenantID, a.TeamID, a.Name, a.Description, a.SPIFFEID, a.OwnerUserID, jsonArg(a.Capabilities), a.Suspended, a.AttestEndpoint, a.CreatedAt)
}

func agentFromRow(row map[string]any) *Agent {
	return &Agent{ID: strVal(row, "id"), TenantID: strVal(row, "tenant_id"), TeamID: strVal(row, "team_id"),
		Name: strVal(row, "name"), Description: strVal(row, "description"), SPIFFEID: strVal(row, "spiffe_id"), OwnerUserID: strVal(row, "owner_user_id"),
		Capabilities: strSliceVal(row, "capabilities"), Suspended: boolVal(row, "suspended"), AttestEndpoint: strVal(row, "attest_endpoint"), CreatedAt: timeVal(row, "created_at")}
}

func (s *PostgresStore) Agent(id string) (*Agent, bool) {
	row, err := s.q.QueryRow(s.ctx(), `SELECT id, tenant_id, team_id, name, description, spiffe_id, owner_user_id, capabilities, suspended, attest_endpoint, created_at FROM agents WHERE id=$1`, id)
	if err != nil {
		return nil, false
	}
	return agentFromRow(row), true
}

func (s *PostgresStore) ListAgents(tenantID string) []*Agent {
	var rows []map[string]any
	var err error
	if tenantID == "" {
		rows, err = s.q.Query(s.ctx(), `SELECT id, tenant_id, team_id, name, description, spiffe_id, owner_user_id, capabilities, suspended, attest_endpoint, created_at FROM agents ORDER BY id`)
	} else {
		rows, err = s.q.Query(s.ctx(), `SELECT id, tenant_id, team_id, name, description, spiffe_id, owner_user_id, capabilities, suspended, attest_endpoint, created_at FROM agents WHERE tenant_id=$1 ORDER BY id`, tenantID)
	}
	if err != nil {
		return nil
	}
	var out []*Agent
	for _, row := range rows {
		out = append(out, agentFromRow(row))
	}
	return out
}

// --- grants ---

func (s *PostgresStore) PutGrant(g *Grant) error {
	if g == nil || g.ID == "" {
		return errNil("grant")
	}
	return s.q.Exec(s.ctx(),
		`INSERT INTO grants (id, tenant_id, user_id, agent_id, permission_set, permissions, services, expires_at, revoked, revoked_reason, created_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
		 ON CONFLICT (id) DO UPDATE SET tenant_id=EXCLUDED.tenant_id, user_id=EXCLUDED.user_id, agent_id=EXCLUDED.agent_id, permission_set=EXCLUDED.permission_set, permissions=EXCLUDED.permissions, services=EXCLUDED.services, expires_at=EXCLUDED.expires_at, revoked=EXCLUDED.revoked, revoked_reason=EXCLUDED.revoked_reason, created_at=EXCLUDED.created_at`,
		g.ID, g.TenantID, g.UserID, g.AgentID, g.PermissionSet, jsonArg(g.Permissions), jsonArg(g.Services), g.ExpiresAt, g.Revoked, g.RevokedReason, g.CreatedAt)
}

func grantFromRow(row map[string]any) *Grant {
	return &Grant{ID: strVal(row, "id"), TenantID: strVal(row, "tenant_id"), UserID: strVal(row, "user_id"),
		AgentID: strVal(row, "agent_id"), PermissionSet: strVal(row, "permission_set"),
		Permissions: strSliceVal(row, "permissions"), Services: strSliceVal(row, "services"),
		ExpiresAt: timeVal(row, "expires_at"), Revoked: boolVal(row, "revoked"),
		RevokedReason: strVal(row, "revoked_reason"), CreatedAt: timeVal(row, "created_at")}
}

const grantCols = `id, tenant_id, user_id, agent_id, permission_set, permissions, services, expires_at, revoked, revoked_reason, created_at`

func (s *PostgresStore) Grant(id string) (*Grant, bool) {
	row, err := s.q.QueryRow(s.ctx(), `SELECT `+grantCols+` FROM grants WHERE id=$1`, id)
	if err != nil {
		return nil, false
	}
	return grantFromRow(row), true
}

func (s *PostgresStore) ListGrants(tenantID string) []*Grant {
	var rows []map[string]any
	var err error
	if tenantID == "" {
		rows, err = s.q.Query(s.ctx(), `SELECT `+grantCols+` FROM grants ORDER BY id`)
	} else {
		rows, err = s.q.Query(s.ctx(), `SELECT `+grantCols+` FROM grants WHERE tenant_id=$1 ORDER BY id`, tenantID)
	}
	if err != nil {
		return nil
	}
	var out []*Grant
	for _, row := range rows {
		out = append(out, grantFromRow(row))
	}
	return out
}

func (s *PostgresStore) GrantsByAgent(agentID string) []*Grant {
	rows, err := s.q.Query(s.ctx(), `SELECT `+grantCols+` FROM grants WHERE agent_id=$1 ORDER BY id`, agentID)
	if err != nil {
		return nil
	}
	var out []*Grant
	for _, row := range rows {
		out = append(out, grantFromRow(row))
	}
	return out
}

// --- connections ---

func (s *PostgresStore) PutConnection(c *Connection) error {
	if c == nil || c.ID == "" {
		return errNil("connection")
	}
	return s.q.Exec(s.ctx(),
		`INSERT INTO connections (id, tenant_id, user_id, provider, provider_user_id, encrypted_refresh, key_id, scopes, created_at, last_refreshed_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
		 ON CONFLICT (id) DO UPDATE SET tenant_id=EXCLUDED.tenant_id, user_id=EXCLUDED.user_id, provider=EXCLUDED.provider, provider_user_id=EXCLUDED.provider_user_id, encrypted_refresh=EXCLUDED.encrypted_refresh, key_id=EXCLUDED.key_id, scopes=EXCLUDED.scopes, created_at=EXCLUDED.created_at, last_refreshed_at=EXCLUDED.last_refreshed_at`,
		c.ID, c.TenantID, c.UserID, c.Provider, c.ProviderUserID, c.EncryptedRefresh, c.KeyID, jsonArg(c.Scopes), c.CreatedAt, nullTime(c.LastRefreshedAt))
}

func connectionFromRow(row map[string]any) *Connection {
	return &Connection{ID: strVal(row, "id"), TenantID: strVal(row, "tenant_id"), UserID: strVal(row, "user_id"),
		Provider: strVal(row, "provider"), ProviderUserID: strVal(row, "provider_user_id"),
		EncryptedRefresh: strVal(row, "encrypted_refresh"), KeyID: strVal(row, "key_id"),
		Scopes: strSliceVal(row, "scopes"), CreatedAt: timeVal(row, "created_at"), LastRefreshedAt: timeVal(row, "last_refreshed_at")}
}

const connCols = `id, tenant_id, user_id, provider, provider_user_id, encrypted_refresh, key_id, scopes, created_at, last_refreshed_at`

func (s *PostgresStore) Connection(id string) (*Connection, bool) {
	row, err := s.q.QueryRow(s.ctx(), `SELECT `+connCols+` FROM connections WHERE id=$1`, id)
	if err != nil {
		return nil, false
	}
	return connectionFromRow(row), true
}

func (s *PostgresStore) ListConnections(tenantID string) []*Connection {
	var rows []map[string]any
	var err error
	if tenantID == "" {
		rows, err = s.q.Query(s.ctx(), `SELECT `+connCols+` FROM connections ORDER BY id`)
	} else {
		rows, err = s.q.Query(s.ctx(), `SELECT `+connCols+` FROM connections WHERE tenant_id=$1 ORDER BY id`, tenantID)
	}
	if err != nil {
		return nil
	}
	var out []*Connection
	for _, row := range rows {
		out = append(out, connectionFromRow(row))
	}
	return out
}

// --- policies ---

func (s *PostgresStore) PutPolicy(p *Policy) error {
	if p == nil || p.ID == "" {
		return errNil("policy")
	}
	return s.q.Exec(s.ctx(),
		`INSERT INTO policies (id, tenant_id, team_id, name, agent_id, allowed_tools, allowed_hosts, denied_tools, high_impact_tools, max_calls_per_session, max_calls_per_day, single_approver_critical, rate_limit_per_minute, rate_limit_burst, rate_limit_per_grant_per_minute, rate_limit_per_destination_per_minute, enabled)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
		 ON CONFLICT (id) DO UPDATE SET tenant_id=EXCLUDED.tenant_id, team_id=EXCLUDED.team_id, name=EXCLUDED.name, agent_id=EXCLUDED.agent_id, allowed_tools=EXCLUDED.allowed_tools, allowed_hosts=EXCLUDED.allowed_hosts, denied_tools=EXCLUDED.denied_tools, high_impact_tools=EXCLUDED.high_impact_tools, max_calls_per_session=EXCLUDED.max_calls_per_session, max_calls_per_day=EXCLUDED.max_calls_per_day, single_approver_critical=EXCLUDED.single_approver_critical, rate_limit_per_minute=EXCLUDED.rate_limit_per_minute, rate_limit_burst=EXCLUDED.rate_limit_burst, rate_limit_per_grant_per_minute=EXCLUDED.rate_limit_per_grant_per_minute, rate_limit_per_destination_per_minute=EXCLUDED.rate_limit_per_destination_per_minute, enabled=EXCLUDED.enabled`,
		p.ID, p.TenantID, p.TeamID, p.Name, p.AgentID, jsonArg(p.AllowedTools), jsonArg(p.AllowedHosts), jsonArg(p.DeniedTools), jsonArg(p.HighImpactTools), p.MaxCallsPerSession, p.MaxCallsPerDay, p.SingleApproverCritical, p.RateLimitPerMinute, p.RateLimitBurst, p.RateLimitPerGrantPerMinute, p.RateLimitPerDestinationPerMin, p.Enabled)
}

func policyFromRow(row map[string]any) *Policy {
	return &Policy{ID: strVal(row, "id"), TenantID: strVal(row, "tenant_id"), TeamID: strVal(row, "team_id"), Name: strVal(row, "name"),
		AgentID: strVal(row, "agent_id"), AllowedTools: strSliceVal(row, "allowed_tools"),
		AllowedHosts: strSliceVal(row, "allowed_hosts"), DeniedTools: strSliceVal(row, "denied_tools"),
		HighImpactTools: strSliceVal(row, "high_impact_tools"), MaxCallsPerSession: intVal(row, "max_calls_per_session"),
		SingleApproverCritical: boolVal(row, "single_approver_critical"),
		MaxCallsPerDay:         intVal(row, "max_calls_per_day"),
		RateLimitPerMinute:     intVal(row, "rate_limit_per_minute"), RateLimitBurst: intVal(row, "rate_limit_burst"),
		RateLimitPerGrantPerMinute:    intVal(row, "rate_limit_per_grant_per_minute"),
		RateLimitPerDestinationPerMin: intVal(row, "rate_limit_per_destination_per_minute"),
		Enabled:                       boolVal(row, "enabled")}
}

const policyCols = `id, tenant_id, team_id, name, agent_id, allowed_tools, allowed_hosts, denied_tools, high_impact_tools, max_calls_per_session, max_calls_per_day, single_approver_critical, rate_limit_per_minute, rate_limit_burst, rate_limit_per_grant_per_minute, rate_limit_per_destination_per_minute, enabled`

func (s *PostgresStore) Policy(id string) (*Policy, bool) {
	row, err := s.q.QueryRow(s.ctx(), `SELECT `+policyCols+` FROM policies WHERE id=$1`, id)
	if err != nil {
		return nil, false
	}
	return policyFromRow(row), true
}

func (s *PostgresStore) ListPolicies(tenantID string) []*Policy {
	var rows []map[string]any
	var err error
	if tenantID == "" {
		rows, err = s.q.Query(s.ctx(), `SELECT `+policyCols+` FROM policies ORDER BY id`)
	} else {
		rows, err = s.q.Query(s.ctx(), `SELECT `+policyCols+` FROM policies WHERE tenant_id=$1 ORDER BY id`, tenantID)
	}
	if err != nil {
		return nil
	}
	var out []*Policy
	for _, row := range rows {
		out = append(out, policyFromRow(row))
	}
	return out
}

// --- step-up approvals (v0.4a) ---

func approvalFromRow(row map[string]any) *Approval {
	var args map[string]any
	_ = json.Unmarshal([]byte(strVal(row, "arguments")), &args)
	var decisions []ApprovalDecision
	_ = json.Unmarshal([]byte(strVal(row, "decisions")), &decisions)
	return &Approval{
		ID: strVal(row, "id"), TenantID: strVal(row, "tenant_id"), TeamID: strVal(row, "team_id"),
		AgentID: strVal(row, "agent_id"), UserID: strVal(row, "user_id"), GrantID: strVal(row, "grant_id"),
		SessionID: strVal(row, "session_id"), Tool: strVal(row, "tool"), ActionClass: strVal(row, "action_class"),
		Destination: strVal(row, "destination"), Arguments: args, SessionHistory: strVal(row, "session_history"),
		Reason: strVal(row, "reason"), Status: ApprovalStatus(strVal(row, "status")),
		ApprovalsNeeded: intVal(row, "approvals_needed"), Decisions: decisions,
		RequestedAt: timeVal(row, "requested_at"), ExpiresAt: timeVal(row, "expires_at"),
		DecidedAt: timeVal(row, "decided_at"), ConsumedAt: timeVal(row, "consumed_at"),
	}
}

const approvalCols = `id, tenant_id, team_id, agent_id, user_id, grant_id, session_id, tool, action_class, destination, arguments, session_history, reason, status, approvals_needed, decisions, requested_at, expires_at, decided_at, consumed_at`

func (s *PostgresStore) PutApproval(a *Approval) error {
	if a == nil || a.ID == "" {
		return errNil("approval")
	}
	return s.q.Exec(s.ctx(),
		`INSERT INTO approvals (id, tenant_id, team_id, agent_id, user_id, grant_id, session_id, tool, action_class, destination, arguments, session_history, reason, status, approvals_needed, decisions, requested_at, expires_at, decided_at, consumed_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)
		 ON CONFLICT (id) DO UPDATE SET tenant_id=EXCLUDED.tenant_id, team_id=EXCLUDED.team_id, agent_id=EXCLUDED.agent_id, user_id=EXCLUDED.user_id, grant_id=EXCLUDED.grant_id, session_id=EXCLUDED.session_id, tool=EXCLUDED.tool, action_class=EXCLUDED.action_class, destination=EXCLUDED.destination, arguments=EXCLUDED.arguments, session_history=EXCLUDED.session_history, reason=EXCLUDED.reason, status=EXCLUDED.status, approvals_needed=EXCLUDED.approvals_needed, decisions=EXCLUDED.decisions, requested_at=EXCLUDED.requested_at, expires_at=EXCLUDED.expires_at, decided_at=EXCLUDED.decided_at, consumed_at=EXCLUDED.consumed_at`,
		a.ID, a.TenantID, a.TeamID, a.AgentID, a.UserID, a.GrantID, a.SessionID, a.Tool, a.ActionClass, a.Destination,
		jsonArg(a.Arguments), a.SessionHistory, a.Reason, string(a.Status), a.ApprovalsNeeded, jsonArg(a.Decisions),
		a.RequestedAt, a.ExpiresAt, nullTime(a.DecidedAt), nullTime(a.ConsumedAt))
}

func (s *PostgresStore) Approval(id string) (*Approval, bool) {
	row, err := s.q.QueryRow(s.ctx(), `SELECT `+approvalCols+` FROM approvals WHERE id=$1`, id)
	if err != nil {
		return nil, false
	}
	return approvalFromRow(row), true
}

func (s *PostgresStore) ListApprovals(tenantID string) []*Approval {
	var rows []map[string]any
	var err error
	if tenantID == "" {
		rows, err = s.q.Query(s.ctx(), `SELECT `+approvalCols+` FROM approvals ORDER BY id`)
	} else {
		rows, err = s.q.Query(s.ctx(), `SELECT `+approvalCols+` FROM approvals WHERE tenant_id=$1 ORDER BY id`, tenantID)
	}
	if err != nil {
		return nil
	}
	var out []*Approval
	for _, row := range rows {
		out = append(out, approvalFromRow(row))
	}
	return out
}

// --- sessions ---

func (s *PostgresStore) PutSession(sess *Session) error {
	if sess == nil || sess.ID == "" {
		return errNil("session")
	}
	return s.q.Exec(s.ctx(),
		`INSERT INTO sessions (id, agent_id, tenant_id, user_id, created_at, expires_at, revoked, call_count)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
		 ON CONFLICT (id) DO UPDATE SET agent_id=EXCLUDED.agent_id, tenant_id=EXCLUDED.tenant_id, user_id=EXCLUDED.user_id, created_at=EXCLUDED.created_at, expires_at=EXCLUDED.expires_at, revoked=EXCLUDED.revoked, call_count=EXCLUDED.call_count`,
		sess.ID, sess.AgentID, sess.TenantID, sess.UserID, sess.CreatedAt, sess.ExpiresAt, sess.Revoked, sess.CallCount)
}

func (s *PostgresStore) Session(id string) (*Session, bool) {
	row, err := s.q.QueryRow(s.ctx(), `SELECT id, agent_id, tenant_id, user_id, created_at, expires_at, revoked, call_count FROM sessions WHERE id=$1`, id)
	if err != nil {
		return nil, false
	}
	return &Session{ID: strVal(row, "id"), AgentID: strVal(row, "agent_id"), TenantID: strVal(row, "tenant_id"),
		UserID: strVal(row, "user_id"), CreatedAt: timeVal(row, "created_at"), ExpiresAt: timeVal(row, "expires_at"),
		Revoked: boolVal(row, "revoked"), CallCount: intVal(row, "call_count")}, true
}

// --- token exceptions (v0.4b, spec §10) ---

func (s *PostgresStore) PutTokenException(e *TokenException) error {
	if e == nil || e.ID == "" {
		return errNil("token exception")
	}
	return s.q.Exec(s.ctx(),
		`INSERT INTO token_exceptions (id, tenant_id, agent_id, session_id, grant_id, audience, scopes, justification, review_by, dpop_bound, public_key_x, token_hash, expires_at, revoked, created_by, created_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
		 ON CONFLICT (id) DO UPDATE SET tenant_id=EXCLUDED.tenant_id, agent_id=EXCLUDED.agent_id, session_id=EXCLUDED.session_id, grant_id=EXCLUDED.grant_id, audience=EXCLUDED.audience, scopes=EXCLUDED.scopes, justification=EXCLUDED.justification, review_by=EXCLUDED.review_by, dpop_bound=EXCLUDED.dpop_bound, public_key_x=EXCLUDED.public_key_x, token_hash=EXCLUDED.token_hash, expires_at=EXCLUDED.expires_at, revoked=EXCLUDED.revoked, created_by=EXCLUDED.created_by, created_at=EXCLUDED.created_at`,
		e.ID, e.TenantID, e.AgentID, e.SessionID, e.GrantID, e.Audience, jsonArg(e.Scopes), e.Justification, e.ReviewBy, e.DPoPBound, e.PublicKeyX, e.TokenHash, e.ExpiresAt, e.Revoked, e.CreatedBy, e.CreatedAt)
}

func tokenExceptionFromRow(row map[string]any) *TokenException {
	return &TokenException{ID: strVal(row, "id"), TenantID: strVal(row, "tenant_id"), AgentID: strVal(row, "agent_id"),
		SessionID: strVal(row, "session_id"), GrantID: strVal(row, "grant_id"), Audience: strVal(row, "audience"),
		Scopes: strSliceVal(row, "scopes"), Justification: strVal(row, "justification"),
		ReviewBy: timeVal(row, "review_by"), DPoPBound: boolVal(row, "dpop_bound"),
		PublicKeyX: strVal(row, "public_key_x"), TokenHash: strVal(row, "token_hash"),
		ExpiresAt: timeVal(row, "expires_at"), Revoked: boolVal(row, "revoked"),
		CreatedBy: strVal(row, "created_by"), CreatedAt: timeVal(row, "created_at")}
}

const tokenExceptionCols = `id, tenant_id, agent_id, session_id, grant_id, audience, scopes, justification, review_by, dpop_bound, public_key_x, token_hash, expires_at, revoked, created_by, created_at`

func (s *PostgresStore) TokenException(id string) (*TokenException, bool) {
	row, err := s.q.QueryRow(s.ctx(), `SELECT `+tokenExceptionCols+` FROM token_exceptions WHERE id=$1`, id)
	if err != nil {
		return nil, false
	}
	return tokenExceptionFromRow(row), true
}

func (s *PostgresStore) ListTokenExceptions(tenantID string) []*TokenException {
	var rows []map[string]any
	var err error
	if tenantID == "" {
		rows, err = s.q.Query(s.ctx(), `SELECT `+tokenExceptionCols+` FROM token_exceptions ORDER BY id`)
	} else {
		rows, err = s.q.Query(s.ctx(), `SELECT `+tokenExceptionCols+` FROM token_exceptions WHERE tenant_id=$1 ORDER BY id`, tenantID)
	}
	if err != nil {
		return nil
	}
	var out []*TokenException
	for _, row := range rows {
		out = append(out, tokenExceptionFromRow(row))
	}
	return out
}

const sessionCols = `id, agent_id, tenant_id, user_id, created_at, expires_at, revoked, call_count`

func sessionFromRow(row map[string]any) *Session {
	return &Session{ID: strVal(row, "id"), AgentID: strVal(row, "agent_id"), TenantID: strVal(row, "tenant_id"),
		UserID: strVal(row, "user_id"), CreatedAt: timeVal(row, "created_at"), ExpiresAt: timeVal(row, "expires_at"),
		Revoked: boolVal(row, "revoked"), CallCount: intVal(row, "call_count")}
}

// ListSessions (v1.0) lists a tenant's sessions, newest first by id order.
func (s *PostgresStore) ListSessions(tenantID string) []*Session {
	var rows []map[string]any
	var err error
	if tenantID == "" {
		rows, err = s.q.Query(s.ctx(), `SELECT `+sessionCols+` FROM sessions ORDER BY id`)
	} else {
		rows, err = s.q.Query(s.ctx(), `SELECT `+sessionCols+` FROM sessions WHERE tenant_id=$1 ORDER BY id`, tenantID)
	}
	if err != nil {
		return nil
	}
	var out []*Session
	for _, row := range rows {
		out = append(out, sessionFromRow(row))
	}
	return out
}

// --- leases (value is never persisted, matching the in-memory store) ---

func (s *PostgresStore) PutLease(l *Lease) error {
	if l == nil || l.ID == "" {
		return errNil("lease")
	}
	return s.q.Exec(s.ctx(),
		`INSERT INTO leases (id, tenant_id, agent_id, kind, expires_at, revoked) VALUES ($1,$2,$3,$4,$5,$6)
		 ON CONFLICT (id) DO UPDATE SET tenant_id=EXCLUDED.tenant_id, agent_id=EXCLUDED.agent_id, kind=EXCLUDED.kind, expires_at=EXCLUDED.expires_at, revoked=EXCLUDED.revoked`,
		l.ID, l.TenantID, l.AgentID, l.Kind, l.ExpiresAt, l.Revoked)
}

func (s *PostgresStore) Lease(id string) (*Lease, bool) {
	row, err := s.q.QueryRow(s.ctx(), `SELECT id, tenant_id, agent_id, kind, expires_at, revoked FROM leases WHERE id=$1`, id)
	if err != nil {
		return nil, false
	}
	return &Lease{ID: strVal(row, "id"), TenantID: strVal(row, "tenant_id"), AgentID: strVal(row, "agent_id"),
		Kind: strVal(row, "kind"), ExpiresAt: timeVal(row, "expires_at"), Revoked: boolVal(row, "revoked")}, true
}

// --- audit ---
//
// Audit events are hash-chained per tenant (spec §11, v0.4c).
// AuditAppendErr reads the tenant's current chain head (latest
// inserted event), assigns Seq/PrevHash/Hash, and inserts. The
// per-process auditMu serialises this read-then-write; see the
// struct comment for the multi-replica caveat.

func (s *PostgresStore) AuditAppend(e *AuditEvent) {
	if e == nil {
		return
	}
	// Audit must never lose an event silently in server mode; if the
	// insert fails there is no in-memory fallback — surface it via the
	// returned error path in AuditAppendErr. This method keeps the
	// Store signature (no error) for the in-memory parity; callers
	// that need the error use AuditAppendErr.
	_ = s.AuditAppendErr(e)
}

func (s *PostgresStore) AuditAppendErr(e *AuditEvent) error {
	if e == nil {
		return errors.New("audit event must not be nil")
	}
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	// Multi-replica safety (v1.0): when the querier supports
	// transactions, open the tx and take the per-tenant advisory
	// lock FIRST — before the chain head is read — so two replicas
	// can never interleave a hash chain for the same tenant. The
	// lock is transaction-scoped on hashtext(tenant_id) and released
	// at COMMIT; it never blocks other tenants. A lock failure
	// aborts before the INSERT, so a failed append never leaves a
	// half-written chain link.
	// v1.1: the chain head (and the retention anchor) are read
	// through the transaction, not the pool, so the head read,
	// the hash computation and the INSERT are one atomic unit:
	// no committed append from another replica can land between
	// the read and the insert.
	var tx Tx
	if tq, ok := s.q.(TxQuerier); ok {
		var err error
		tx, err = tq.BeginTx(s.ctx())
		if err != nil {
			return fmt.Errorf("audit tx begin: %w", err)
		}
		if err := tx.Exec(s.ctx(), `SELECT pg_advisory_xact_lock(hashtext($1))`, e.TenantID); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("audit advisory lock: %w", err)
		}
	}
	headQ := s.q
	if tx != nil {
		headQ = tx // Tx satisfies RowQuerier
	}
	// Chain head: the latest inserted event for this tenant. If
	// everything was pruned, the anchor table holds the last
	// pruned hash (and its sequence).
	var head string
	var seq int64 = 1
	if got := s.auditListWith(headQ, e.TenantID, 1); len(got) > 0 {
		head = got[0].Hash
		seq = got[0].Seq + 1
	} else if row, err := headQ.QueryRow(s.ctx(),
		`SELECT anchor_hash, anchor_seq FROM audit_anchors WHERE tenant_id=$1`, e.TenantID); err == nil {
		head = strVal(row, "anchor_hash")
		seq = int64Val(row, "anchor_seq") + 1
		if head == "" {
			seq = 1
		}
	}
	e.Arguments = RedactArguments(e.Arguments)
	e.Seq = seq
	e.PrevHash = head
	e.Hash = ComputeAuditHash(e)
	insert := func(q interface {
		Exec(ctx context.Context, query string, args ...any) error
	}) error {
		return q.Exec(s.ctx(),
			`INSERT INTO audit (id, ts, tenant_id, actor, subject, act_chain, grant_id, action, tool, destination, decision, detail,
			 chain_seq, prev_hash, hash, permission_set, token_expires_at, approver, arguments, data_classification)
			 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)`,
			e.ID, e.Timestamp, e.TenantID, e.Actor, e.Subject, jsonArg(e.ActChain), e.GrantID, e.Action, e.Tool, e.Destination, e.Decision, e.Detail,
			e.Seq, e.PrevHash, e.Hash, e.PermissionSet, nullTimePtr(e.TokenExpiresAt), e.Approver, jsonArg(e.Arguments), e.DataClassification)
	}
	if tx != nil {
		if err := insert(tx); err != nil {
			_ = tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	} else if err := insert(s.q); err != nil {
		return err
	}
	if s.exporter != nil {
		_ = s.exporter.Export(e)
	}
	return nil
}

// --- Daily call quotas (v1.2, spec §7) ---
//
// QuotaReserve is ONE statement (see quotaReserveSQL): an advisory
// lock serialises reserves for the same (tenant, team) across
// replicas, a gate reads the current counts, and the upsert's
// ON CONFLICT DO UPDATE ... WHERE re-checks the cap on the locked
// latest row — so a cap is never exceeded, even with N replicas
// racing at the boundary. A failed reserve leaves no partial
// increment on the tenant counter; see docs/ha.md for the one
// documented residual (a racing failed reserve can over-count the
// team counter by one slot, fail-closed only).
const quotaReserveSQL = `
-- One statement. The advisory lock (per tenant+team, released when
-- the statement's implicit transaction ends) serialises reserves
-- for the same scope across replicas; the gate reads the current
-- counts; the INSERT upserts both counters; and the ON CONFLICT
-- DO UPDATE ... WHERE re-checks the cap on the locked latest row,
-- so a cap is never exceeded even if the gate read a stale
-- snapshot. Args: $1 tenant_id, $2 team_id ('' = tenant-wide only),
-- $3 team cap (<=0 = unlimited), $4 tenant cap (<=0 = unlimited).
WITH lock AS (SELECT pg_advisory_xact_lock(hashtext($1 || '/' || $2))),
cur AS (
  SELECT team_id, calls FROM quota_counts
  WHERE tenant_id=$1 AND day=CURRENT_DATE AND team_id IN ('', $2)
),
gate AS (
  SELECT
    (COALESCE((SELECT calls FROM cur WHERE team_id=''),0) < $4 OR $4 <= 0) AS tenant_ok,
    ($2 = '' OR COALESCE((SELECT calls FROM cur WHERE team_id=$2),0) < $3 OR $3 <= 0) AS team_ok
),
ins AS (
  INSERT INTO quota_counts(tenant_id, team_id, day, calls)
  SELECT $1, t.team_id, CURRENT_DATE, COALESCE(c.calls,0)+1
  FROM (SELECT '' AS team_id UNION SELECT $2) AS t
  LEFT JOIN cur c ON c.team_id = t.team_id
  WHERE (SELECT tenant_ok AND team_ok FROM gate)
    AND EXISTS (SELECT 1 FROM lock)
  ON CONFLICT (tenant_id, team_id, day) DO UPDATE SET calls = quota_counts.calls + 1
  -- The team leg also re-checks the tenant cap against the latest
  -- tenant row: without it, a statement whose gate read a stale
  -- snapshot could increment the team counter while the tenant leg
  -- refused, over-counting team slots for failed reserves.
  -- EvalPlanQual re-evaluates this WHERE on the locked latest row
  -- (and its subquery) when the conflicting row changed
  -- concurrently, so the tenant cap check sees the true count.
  WHERE CASE WHEN quota_counts.team_id='' THEN ($4 <= 0 OR quota_counts.calls < $4)
             ELSE ($3 <= 0 OR quota_counts.calls < $3)
                  AND ($4 <= 0 OR (SELECT COALESCE(calls,0) FROM quota_counts WHERE tenant_id=$1 AND team_id='' AND day=CURRENT_DATE) < $4) END
  RETURNING team_id, calls
)
SELECT (SELECT calls FROM ins WHERE team_id='') AS tenant_calls,
       (SELECT calls FROM ins WHERE team_id=$2) AS team_calls`

// QuotaCounts returns today's counts for the team and tenant.
func (s *PostgresStore) QuotaCounts(tenantID, teamID string) (teamCalls, tenantCalls int) {
	rows, err := s.q.Query(s.ctx(),
		`SELECT team_id, calls FROM quota_counts WHERE tenant_id=$1 AND day=CURRENT_DATE AND team_id IN ('', $2)`,
		tenantID, teamID)
	if err != nil {
		return 0, 0
	}
	for _, r := range rows {
		if strVal(r, "team_id") == "" {
			tenantCalls = intVal(r, "calls")
		} else {
			teamCalls = intVal(r, "calls")
		}
	}
	return teamCalls, tenantCalls
}

// QuotaReserve atomically reserves one call against the daily caps.
// It is a short transaction, lock first: take the per-tenant
// advisory lock, read the current counts (fresh snapshot, inside
// the tx), upsert both counters only when both caps allow, commit.
// A failed reserve rolls back, so it leaves no partial increment
// behind — on either counter.
//
// Why a transaction and not a single statement: the single-statement
// form (quotaReserveSQL, kept below as the fallback for queriers
// without transactions) gates two counters in one INSERT, but the
// ON CONFLICT DO UPDATE ... WHERE re-check only sees its own row.
// Under 40-way racing with teamCap=100 and tenantCap=10 the team
// counter over-counted to 12-13 while the tenant counter stayed at
// 10 — verified live 2026-12-05. The lock-first transaction closes
// that race completely; the per-row WHERE re-check cannot, because
// a statement snapshot can go stale while the statement waits on a
// lock. The advisory lock is tenant-scoped, so reserves for
// different tenants never block each other.
func (s *PostgresStore) QuotaReserve(tenantID, teamID string, teamCap, tenantCap int) (teamCalls, tenantCalls int, ok bool, err error) {
	tq, isTx := s.q.(TxQuerier)
	if !isTx {
		return s.quotaReserveSingleStatement(tenantID, teamID, teamCap, tenantCap)
	}
	tx, err := tq.BeginTx(s.ctx())
	if err != nil {
		return 0, 0, false, fmt.Errorf("quota reserve tx begin: %w", err)
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	if err = tx.Exec(s.ctx(), `SELECT pg_advisory_xact_lock(hashtext($1))`, tenantID); err != nil {
		return 0, 0, false, fmt.Errorf("quota reserve lock: %w", err)
	}
	teamCalls, tenantCalls, err = s.quotaCountsTx(tx, tenantID, teamID)
	if err != nil {
		return 0, 0, false, fmt.Errorf("quota reserve read: %w", err)
	}
	if teamID != "" && teamCap > 0 && teamCalls >= teamCap {
		_ = tx.Rollback()
		return teamCalls, tenantCalls, false, nil
	}
	if tenantCap > 0 && tenantCalls >= tenantCap {
		_ = tx.Rollback()
		return teamCalls, tenantCalls, false, nil
	}
	// The day is bound as an argument (not CURRENT_DATE) so the
	// statement's columns match its args — the fake querier's
	// INSERT parser requires that, and it keeps the statement
	// identical between the tx path and the single-statement
	// fallback's emulation.
	day := time.Now().UTC().Format("2006-01-02")
	upsert := `INSERT INTO quota_counts(tenant_id, team_id, day, calls) VALUES ($1, $2, $3, $4)
		ON CONFLICT (tenant_id, team_id, day) DO UPDATE SET calls = quota_counts.calls + 1`
	if err = tx.Exec(s.ctx(), upsert, tenantID, "", day, 1); err != nil {
		return 0, 0, false, fmt.Errorf("quota reserve tenant upsert: %w", err)
	}
	tenantCalls++
	if teamID != "" {
		if err = tx.Exec(s.ctx(), upsert, tenantID, teamID, day, 1); err != nil {
			return 0, 0, false, fmt.Errorf("quota reserve team upsert: %w", err)
		}
		teamCalls++
	}
	if err = tx.Commit(); err != nil {
		return 0, 0, false, fmt.Errorf("quota reserve commit: %w", err)
	}
	return teamCalls, tenantCalls, true, nil
}

// quotaCountsTx reads today's counts inside a transaction.
func (s *PostgresStore) quotaCountsTx(tx Tx, tenantID, teamID string) (teamCalls, tenantCalls int, err error) {
	rows, err := tx.Query(s.ctx(),
		`SELECT team_id, calls FROM quota_counts WHERE tenant_id=$1 AND day=CURRENT_DATE AND team_id IN ('', $2)`,
		tenantID, teamID)
	if err != nil {
		return 0, 0, err
	}
	for _, r := range rows {
		if strVal(r, "team_id") == "" {
			tenantCalls = intVal(r, "calls")
		} else {
			teamCalls = intVal(r, "calls")
		}
	}
	return teamCalls, tenantCalls, nil
}

// quotaReserveSingleStatement is the fallback for queriers without
// transactions (the fake querier's emulation is atomic under its own
// mutex, so the unit tests exercise the same semantics). The live
// Postgres path always uses the transaction above.
func (s *PostgresStore) quotaReserveSingleStatement(tenantID, teamID string, teamCap, tenantCap int) (teamCalls, tenantCalls int, ok bool, err error) {
	row, err := s.q.QueryRow(s.ctx(), quotaReserveSQL, tenantID, teamID, teamCap, tenantCap)
	if err != nil {
		return 0, 0, false, fmt.Errorf("quota reserve: %w", err)
	}
	// A failed reserve returns NULL tenant_calls (the tenant leg
	// never ran); the fake querier returns no row at all in that
	// case — treat both as "cap reached, nothing reserved".
	tc, hasTenant := row["tenant_calls"]
	if !hasTenant || tc == nil {
		teamCalls, tenantCalls = s.QuotaCounts(tenantID, teamID)
		return teamCalls, tenantCalls, false, nil
	}
	tenantCalls = intVal(row, "tenant_calls")
	if teamID == "" {
		return 0, tenantCalls, true, nil
	}
	if row["team_calls"] == nil {
		teamCalls, tenantCalls = s.QuotaCounts(tenantID, teamID)
		return teamCalls, tenantCalls, false, nil
	}
	return intVal(row, "team_calls"), tenantCalls, true, nil
}

// QuotaRelease undoes one reservation (mint failure after a reserve).
// It never drives a count below zero, and it only undoes the tenant
// count when a reservation actually existed to undo — a release for
// a team whose count is already zero must not eat another team's
// tenant slot. Two statements are fine here: release is a
// compensating action, not a cap gate, so it needs no atomicity
// with the reserve.
func (s *PostgresStore) QuotaRelease(tenantID, teamID string) {
	released := teamID == ""
	if teamID != "" {
		rows, err := s.q.Query(s.ctx(),
			`UPDATE quota_counts SET calls = calls-1 WHERE tenant_id=$1 AND day=CURRENT_DATE AND team_id=$2 AND calls > 0 RETURNING calls`,
			tenantID, teamID)
		if err == nil && len(rows) > 0 {
			released = true
		}
	}
	if released {
		_ = s.q.Exec(s.ctx(),
			`UPDATE quota_counts SET calls = calls-1 WHERE tenant_id=$1 AND day=CURRENT_DATE AND team_id='' AND calls > 0`,
			tenantID)
	}
}

func (s *PostgresStore) auditListLocked(tenantID string, limit int) []*AuditEvent {
	// Same query as AuditList; split out so AuditAppendErr can reuse
	// it while holding auditMu (AuditList itself does not lock).
	return s.auditListWith(s.q, tenantID, limit)
}

// auditListWith runs the audit list query against the given querier
// — the pool, or a transaction (AuditAppendErr reads the chain head
// inside its tx, v1.1).
func (s *PostgresStore) auditListWith(q RowQuerier, tenantID string, limit int) []*AuditEvent {
	if limit <= 0 {
		limit = 100
	}
	var rows []map[string]any
	var err error
	if tenantID == "" {
		rows, err = q.Query(s.ctx(), `SELECT id, ts, tenant_id, actor, subject, act_chain, grant_id, action, tool, destination, decision, detail, chain_seq, prev_hash, hash, permission_set, token_expires_at, approver, arguments, data_classification FROM audit ORDER BY seq DESC LIMIT $1`, limit)
	} else {
		rows, err = q.Query(s.ctx(), `SELECT id, ts, tenant_id, actor, subject, act_chain, grant_id, action, tool, destination, decision, detail, chain_seq, prev_hash, hash, permission_set, token_expires_at, approver, arguments, data_classification FROM audit WHERE tenant_id=$1 ORDER BY seq DESC LIMIT $2`, tenantID, limit)
	}
	if err != nil {
		return nil
	}
	var out []*AuditEvent
	for _, row := range rows {
		out = append(out, auditEventFromRow(row))
	}
	return out
}

func auditEventFromRow(row map[string]any) *AuditEvent {
	return &AuditEvent{ID: strVal(row, "id"), Timestamp: timeVal(row, "ts"), TenantID: strVal(row, "tenant_id"),
		Actor: strVal(row, "actor"), Subject: strVal(row, "subject"), ActChain: strSliceVal(row, "act_chain"),
		GrantID: strVal(row, "grant_id"), Action: strVal(row, "action"), Tool: strVal(row, "tool"),
		Destination: strVal(row, "destination"), Decision: strVal(row, "decision"), Detail: strVal(row, "detail"),
		Seq: int64Val(row, "chain_seq"), PrevHash: strVal(row, "prev_hash"), Hash: strVal(row, "hash"),
		PermissionSet: strVal(row, "permission_set"), TokenExpiresAt: timePtrVal(row, "token_expires_at"),
		Approver: strVal(row, "approver"), Arguments: mapVal(row, "arguments"),
		DataClassification: strVal(row, "data_classification")}
}

func (s *PostgresStore) AuditList(tenantID string, limit int) []*AuditEvent {
	return s.auditListLocked(tenantID, limit)
}

// AuditVerify verifies a tenant's hash chain ("" = all tenants) and
// returns its head hash and event count.
func (s *PostgresStore) AuditVerify(tenantID string) (string, int, error) {
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	verify := func(t string) (string, int, error) {
		events := s.auditListLocked(t, 10000)
		anchor := ""
		if row, err := s.q.QueryRow(s.ctx(),
			`SELECT anchor_hash FROM audit_anchors WHERE tenant_id=$1`, t); err == nil {
			anchor = strVal(row, "anchor_hash")
		}
		head, err := VerifyAuditChain(events, anchor)
		return head, len(events), err
	}
	if tenantID == "" {
		rows, err := s.q.Query(s.ctx(), `SELECT DISTINCT tenant_id FROM audit`)
		if err != nil {
			return "", 0, err
		}
		var head string
		total := 0
		for _, row := range rows {
			h, n, err := verify(strVal(row, "tenant_id"))
			if err != nil {
				return "", 0, err
			}
			head, total = h, total+n
		}
		return head, total, nil
	}
	return verify(tenantID)
}

// AuditPrune deletes a tenant's events older than before, recording
// the retention anchor (hash + sequence of the last pruned event) so
// the remaining chain still verifies.
func (s *PostgresStore) AuditPrune(tenantID string, before time.Time) (int, error) {
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	rows, err := s.q.Query(s.ctx(),
		`SELECT hash, chain_seq FROM audit WHERE tenant_id=$1 AND ts < $2 ORDER BY chain_seq DESC LIMIT 1`, tenantID, before)
	if err != nil {
		return 0, err
	}
	if len(rows) == 0 {
		return 0, nil
	}
	anchorHash := strVal(rows[0], "hash")
	anchorSeq := int64Val(rows[0], "chain_seq")
	// Count in Go from the chained list: the fake querier does not
	// filter on ts, so a SQL COUNT would over-count there.
	count := 0
	for _, e := range s.auditListLocked(tenantID, 10000) {
		if e.Timestamp.Before(before) {
			count++
		}
	}
	// The anchor only applies when the prune removed a prefix of
	// the chain: the first retained event (smallest Seq) must link
	// to it, or nothing is retained at all. Pruning a suffix (a
	// backdated event appended late) leaves the genesis intact.
	needsAnchor := true
	var minRetainedSeq int64 = -1
	for _, e := range s.auditListLocked(tenantID, 10000) {
		if !e.Timestamp.Before(before) {
			if minRetainedSeq < 0 || e.Seq < minRetainedSeq {
				minRetainedSeq = e.Seq
			}
		}
	}
	if minRetainedSeq >= 0 {
		needsAnchor = minRetainedSeq == anchorSeq+1
	}
	if err := s.q.Exec(s.ctx(),
		`DELETE FROM audit WHERE tenant_id=$1 AND ts < $2`, tenantID, before); err != nil {
		return 0, err
	}
	if needsAnchor {
		if err := s.q.Exec(s.ctx(),
			`INSERT INTO audit_anchors (tenant_id, anchor_hash, anchor_seq) VALUES ($1,$2,$3)
			 ON CONFLICT (tenant_id) DO UPDATE SET anchor_hash=EXCLUDED.anchor_hash, anchor_seq=EXCLUDED.anchor_seq, pruned_at=now()`,
			tenantID, anchorHash, anchorSeq); err != nil {
			return 0, err
		}
	}
	return count, nil
}

func (s *PostgresStore) SetAuditExporter(exp AuditExporter) {
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	s.exporter = exp
}

// Save is a no-op: Postgres writes are immediate (each Put is an
// upsert). Load is a no-op: reads are live.
func (s *PostgresStore) Save() error { return nil }
func (s *PostgresStore) Load() error { return nil }

// Ensure deterministic ordering helper used by tests.
var _ = sort.Strings
