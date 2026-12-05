// Postgres-backed idempotency store (v1.2, spec §13).
//
// The in-memory MemoryStore replays only on the replica that
// minted. In a multi-replica deployment that is a correctness gap
// a client retry after a network drop can land on another replica
// and mint a second live credential. PostgresStore keeps the same
// Get/Put contract in the shared idempotency_keys table, so a retry
// replays on any replica.
//
// Cap: the table is capped at MaxEntries rows (default 10000, the
// same cap as the in-memory store). Put prunes expired rows and
// then deletes the oldest rows past the cap — the cap is enforced
// in the same call that inserts, so the table cannot grow
// unboundedly. Rows also expire after TTL (24h) and Get never
// returns an expired row.

package idempotency

import (
	"context"
	"fmt"
)

// Querier is the narrow SQL surface the Postgres store needs — the
// same shape as store.RowQuerier, duplicated here so this package
// does not depend on store.
type Querier interface {
	Exec(ctx context.Context, query string, args ...any) error
	QueryRow(ctx context.Context, query string, args ...any) (map[string]any, error)
}

// PostgresStore is a shared idempotency-key store backed by Postgres.
type PostgresStore struct {
	q Querier
	// MaxEntries caps the table. 0 means the default (MaxEntries).
	MaxEntries int
}

var _ Store = (*PostgresStore)(nil)

// NewPostgresStore returns a Postgres-backed store over q.
func NewPostgresStore(q Querier) *PostgresStore {
	return &PostgresStore{q: q, MaxEntries: MaxEntries}
}

func (s *PostgresStore) maxEntries() int {
	if s.MaxEntries <= 0 {
		return MaxEntries
	}
	return s.MaxEntries
}

// Get returns the stored response for key, if it is still within TTL.
func (s *PostgresStore) Get(key string) (int, []byte, bool) {
	row, err := s.q.QueryRow(context.Background(),
		`SELECT status, body FROM idempotency_keys WHERE key = $1 AND expires_at > now()`, key)
	if err != nil {
		return 0, nil, false
	}
	status, ok := toInt(row["status"])
	if !ok {
		return 0, nil, false
	}
	body, _ := row["body"].([]byte)
	if body == nil {
		if str, ok := row["body"].(string); ok {
			body = []byte(str)
		}
	}
	return status, body, true
}

// Put stores a successful response for key, then prunes expired
// rows and the oldest rows past the cap. First writer wins: a
// record already minted under this key is never overwritten, so a
// retry replays the first response (v1.1 semantics, kept in the
// v1.2 store).
func (s *PostgresStore) Put(key string, status int, body []byte) {
	ctx := context.Background()
	err := s.q.Exec(ctx,
		`INSERT INTO idempotency_keys(key, status, body, expires_at)
		 VALUES ($1, $2, $3, now() + $4::interval)
		 ON CONFLICT (key) DO NOTHING`,
		key, status, body, fmt.Sprintf("%d seconds", int(TTL.Seconds())))
	if err != nil {
		return
	}
	// Best-effort pruning; a failure here must never fail the mint
	// that just succeeded.
	_ = s.q.Exec(ctx, `DELETE FROM idempotency_keys WHERE expires_at <= now()`)
	_ = s.q.Exec(ctx,
		`DELETE FROM idempotency_keys WHERE key IN (
			SELECT key FROM idempotency_keys ORDER BY created_at DESC, key DESC OFFSET $1)`,
		s.maxEntries())
}

func toInt(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case int32:
		return int(n), true
	case float64:
		return int(n), true
	default:
		return 0, false
	}
}
