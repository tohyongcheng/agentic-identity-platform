// Shared revocation state (v1.3, spec §11/§13).
//
// The in-process RevocationCache (signals.go) only remembers what
// this replica saw: a revoke on replica A is invisible to replica
// B until an SSF signal reaches it — and a replica that was down
// never sees the signal at all. SharedRevocationCache fixes that
// by writing every revocation to a shared table and reading it
// back on a miss, so revocation state is durable and queryable
// across replicas regardless of signal delivery.
//
// Layout: a small in-process hot map (positives only — a miss is
// never cached, so a revocation that lands a millisecond later is
// still seen) over a RevocationBackend. The Postgres backend is
// the default shared one; the in-memory RevocationCache stays the
// local-mode backend (single process, no sharing needed).
//
// The broker records into the cache on every Revoke and consults
// it in Exchange: a revoked grant/session/agent/user is denied
// even when the replica's own store has not yet seen the mutation
// (e.g. in-memory replicas behind a load balancer). Recording
// failure never fails the revoke — the store mutation already
// happened and is audited; the failure itself is audited.
package signals

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"time"
)

// RevocationsDDL is the v1.3 schema for the Postgres revocation
// backend. Idempotent; applied by PostgresStore.Migrate alongside
// the v1 schema (see internal/store/postgres.go).
const RevocationsDDL = `
CREATE TABLE IF NOT EXISTS revocations (
  kind TEXT NOT NULL, id TEXT NOT NULL, tenant_id TEXT NOT NULL DEFAULT '',
  revoked_at TIMESTAMPTZ NOT NULL, reason TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (kind, id)
);
CREATE INDEX IF NOT EXISTS idx_revocations_tenant ON revocations(tenant_id);
`

// RevocationBackend is the shared store behind a
// SharedRevocationCache.
type RevocationBackend interface {
	// Record persists a revocation (idempotent: re-recording the
	// same kind:id keeps the earliest revoked_at).
	Record(ctx context.Context, kind, id, tenantID, reason string, at time.Time) error
	// IsRevoked reports whether kind:id is revoked, and when.
	IsRevoked(ctx context.Context, kind, id string) (bool, time.Time, error)
}

// PostgresRevocationBackend stores revocations in Postgres.
type PostgresRevocationBackend struct {
	db *sql.DB
}

// NewPostgresRevocationBackend returns a backend over db. The
// caller must have run the RevocationsDDL migration
// (PostgresStore.Migrate does this).
func NewPostgresRevocationBackend(db *sql.DB) *PostgresRevocationBackend {
	return &PostgresRevocationBackend{db: db}
}

// Record inserts the revocation, keeping the earliest revoked_at
// on conflict.
func (b *PostgresRevocationBackend) Record(ctx context.Context, kind, id, tenantID, reason string, at time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_, err := b.db.ExecContext(ctx,
		`INSERT INTO revocations(kind, id, tenant_id, revoked_at, reason) VALUES ($1,$2,$3,$4,$5)
		 ON CONFLICT (kind, id) DO NOTHING`,
		kind, id, tenantID, at, reason)
	return err
}

// IsRevoked reads one revocation record.
func (b *PostgresRevocationBackend) IsRevoked(ctx context.Context, kind, id string) (bool, time.Time, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var at time.Time
	err := b.db.QueryRowContext(ctx,
		`SELECT revoked_at FROM revocations WHERE kind = $1 AND id = $2`, kind, id).Scan(&at)
	if errors.Is(err, sql.ErrNoRows) {
		return false, time.Time{}, nil
	}
	if err != nil {
		return false, time.Time{}, err
	}
	return true, at, nil
}

var _ RevocationBackend = (*PostgresRevocationBackend)(nil)

// SharedRevocationCache is a RevocationCache backed by a shared
// store. It is also a Hub consumer: Consume records inbound
// signals, so a replica that receives a signal persists it for
// every other replica.
type SharedRevocationCache struct {
	mu      sync.RWMutex
	revoked map[string]time.Time // "kind:id" -> revoked at (positives only)
	backend RevocationBackend
}

// NewSharedRevocationCache returns a cache over backend. A nil
// backend means in-process only (same behaviour as
// RevocationCache); pass a Postgres backend in server mode.
func NewSharedRevocationCache(backend RevocationBackend) *SharedRevocationCache {
	return &SharedRevocationCache{revoked: map[string]time.Time{}, backend: backend}
}

func (c *SharedRevocationCache) Name() string { return "shared-revocation-cache" }

// Consume records an inbound revocation signal in the shared store
// and the hot map.
func (c *SharedRevocationCache) Consume(ctx context.Context, ev Event) error {
	if err := c.Record(ctx, ev.Subject.Kind, ev.Subject.ID, ev.Subject.TenantID, ev.Reason, ev.IssuedAt); err != nil {
		return err
	}
	return nil
}

// Record persists a revocation and updates the hot map. A backend
// error is returned to the caller (the broker audits it); the hot
// map is still updated so this replica denies immediately.
func (c *SharedRevocationCache) Record(ctx context.Context, kind, id, tenantID, reason string, at time.Time) error {
	c.mu.Lock()
	c.revoked[kind+":"+id] = at
	c.mu.Unlock()
	if c.backend == nil {
		return nil
	}
	return c.backend.Record(ctx, kind, id, tenantID, reason, at)
}

// Revoked reports whether kind:id is revoked, checking the hot map
// first and the shared backend on a miss. A backend error fails
// closed (true) — a replica that cannot ask the shared store must
// not mint on the assumption the subject is live.
func (c *SharedRevocationCache) Revoked(kind, id string) bool {
	c.mu.RLock()
	at, ok := c.revoked[kind+":"+id]
	c.mu.RUnlock()
	if ok {
		_ = at
		return true
	}
	if c.backend == nil {
		return false
	}
	revoked, at, err := c.backend.IsRevoked(context.Background(), kind, id)
	if err != nil {
		return true // fail closed on backend error
	}
	if revoked {
		c.mu.Lock()
		c.revoked[kind+":"+id] = at
		c.mu.Unlock()
	}
	return revoked
}

// RevokedAt returns when kind:id was revoked, if it was.
func (c *SharedRevocationCache) RevokedAt(kind, id string) (time.Time, bool) {
	if !c.Revoked(kind, id) {
		return time.Time{}, false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	t, ok := c.revoked[kind+":"+id]
	return t, ok
}

var _ Consumer = (*SharedRevocationCache)(nil)
