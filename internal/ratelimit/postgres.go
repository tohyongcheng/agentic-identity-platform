// Package ratelimit — shared backends (v1.3, spec §10/§13).
//
// The in-process LimiterImpl is the local-mode default. In server
// mode the broker wires a shared limiter so a per-agent ceiling is
// enforced across replicas: a hijacked agent's 60/min is 60/min
// total, not 60/min per replica. Two backends:
//
//   - PostgresLimiter: token buckets in a rate_limit_buckets table.
//     Allow runs in a transaction that locks the bucket row (SELECT
//     ... FOR UPDATE), so two replicas racing on the last token
//     cannot both succeed. This is the default shared backend — it
//     needs no extra service beyond the Postgres the platform
//     already uses.
//   - RedisLimiter: the same token bucket as a Lua script (atomic
//     by Redis's single-threaded execution), for deployments that
//     already run Redis. Optional; see NewRedisLimiter.
//
// Both fail CLOSED on a backend error: a shared limiter that
// silently stopped limiting would be worse than a denied call, and
// the denial is audited and metered like any other rate-limit
// breach. If Postgres/Redis is on the request path, keep it
// healthy — or run the in-memory limiter and accept per-replica
// ceilings (documented in docs/rate-limiting.md).
package ratelimit

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"time"
)

// RateLimitBucketsDDL is the v1.3 schema for the Postgres limiter.
// Idempotent; applied by PostgresStore.Migrate alongside the v1
// schema (see internal/store/postgres.go).
const RateLimitBucketsDDL = `
CREATE TABLE IF NOT EXISTS rate_limit_buckets (
  key TEXT PRIMARY KEY, tokens DOUBLE PRECISION NOT NULL,
  last_refill TIMESTAMPTZ NOT NULL,
  per_minute INT NOT NULL, burst INT NOT NULL
);
`

// PostgresLimiter is a shared token-bucket limiter over Postgres.
type PostgresLimiter struct {
	db  *sql.DB
	now func() time.Time // nil = time.Now; injectable for tests
}

// NewPostgresLimiter returns a limiter backed by db. The caller
// must have run the RateLimitBucketsDDL migration (PostgresStore
// .Migrate does this when the table is part of MigrationDDL).
func NewPostgresLimiter(db *sql.DB) *PostgresLimiter {
	return &PostgresLimiter{db: db}
}

func (l *PostgresLimiter) clock() time.Time {
	if l.now != nil {
		return l.now()
	}
	return time.Now()
}

// Allow atomically consumes one token for key under lim.
func (l *PostgresLimiter) Allow(key string, lim Limit) (bool, time.Duration) {
	if lim.PerMinute <= 0 {
		return true, 0
	}
	burst := lim.Burst
	if burst <= 0 {
		burst = 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tx, err := l.db.BeginTx(ctx, nil)
	if err != nil {
		return false, 0
	}
	defer tx.Rollback()
	now := l.clock()
	var tokens float64
	var last time.Time
	var perMin, storedBurst int
	err = tx.QueryRowContext(ctx,
		`SELECT tokens, last_refill, per_minute, burst FROM rate_limit_buckets WHERE key = $1 FOR UPDATE`, key).
		Scan(&tokens, &last, &perMin, &storedBurst)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		// First use: start full, consume one.
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO rate_limit_buckets(key, tokens, last_refill, per_minute, burst) VALUES ($1, $2, $3, $4, $5)`,
			key, float64(burst-1), now, lim.PerMinute, burst); err != nil {
			return false, 0
		}
		if err := tx.Commit(); err != nil {
			return false, 0
		}
		return true, 0
	case err != nil:
		return false, 0
	default:
		// Refill from the stored rate, then apply the current
		// config (a policy change narrows/widens the bucket
		// immediately; tokens clamp to the new burst).
		refilled := tokens + now.Sub(last).Seconds()*float64(perMin)/60.0
		if refilled > float64(burst) {
			refilled = float64(burst)
		}
		if refilled < 0 {
			refilled = 0
		}
		if refilled >= 1 {
			if _, err := tx.ExecContext(ctx,
				`UPDATE rate_limit_buckets SET tokens = $2, last_refill = $3, per_minute = $4, burst = $5 WHERE key = $1`,
				key, refilled-1, now, lim.PerMinute, burst); err != nil {
				return false, 0
			}
			if err := tx.Commit(); err != nil {
				return false, 0
			}
			return true, 0
		}
		// Denied: persist the refilled value + current config so
		// the next attempt sees the same state.
		if _, err := tx.ExecContext(ctx,
			`UPDATE rate_limit_buckets SET tokens = $2, last_refill = $3, per_minute = $4, burst = $5 WHERE key = $1`,
			key, refilled, now, lim.PerMinute, burst); err != nil {
			return false, 0
		}
		if err := tx.Commit(); err != nil {
			return false, 0
		}
		deficit := 1 - refilled
		wait := time.Duration(deficit * 60.0 / float64(lim.PerMinute) * float64(time.Second))
		return false, wait
	}
}

// Remaining reports the refilled token count without consuming
// one. It is advisory: a concurrent replica may consume between
// the read and the caller's Allow.
func (l *PostgresLimiter) Remaining(key string, lim Limit) float64 {
	if lim.PerMinute <= 0 {
		return -1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var tokens float64
	var last time.Time
	var perMin, burst int
	err := l.db.QueryRowContext(ctx,
		`SELECT tokens, last_refill, per_minute, burst FROM rate_limit_buckets WHERE key = $1`, key).
		Scan(&tokens, &last, &perMin, &burst)
	if errors.Is(err, sql.ErrNoRows) {
		if lim.Burst > 0 {
			return float64(lim.Burst)
		}
		return 1
	}
	if err != nil {
		return -1
	}
	now := l.clock()
	refilled := tokens + now.Sub(last).Seconds()*float64(perMin)/60.0
	return math.Min(float64(burst), math.Max(0, refilled))
}

var _ Limiter = (*PostgresLimiter)(nil)
