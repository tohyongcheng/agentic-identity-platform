package idempotency_test

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/idempotency"
	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
)

// fakeQuerier is a minimal in-memory stand-in for a Postgres
// connection, matching the SQL shapes PostgresStore emits.
type fakeQuerier struct {
	mu    sync.Mutex
	rows  map[string]fakeRow
	order []string
}

type fakeRow struct {
	status    int
	body      []byte
	expiresAt time.Time
	createdAt time.Time
}

func (f *fakeQuerier) Exec(ctx context.Context, query string, args ...any) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case strings.Contains(query, "INSERT INTO idempotency_keys"):
		key := args[0].(string)
		if _, ok := f.rows[key]; ok {
			// ON CONFLICT (key) DO NOTHING: first writer wins.
			return nil
		}
		f.order = append(f.order, key)
		f.rows[key] = fakeRow{status: args[1].(int), body: args[2].([]byte),
			expiresAt: time.Now().Add(idempotency.TTL), createdAt: time.Now()}
	case strings.Contains(query, "expires_at <= now()"):
		for k, r := range f.rows {
			if !r.expiresAt.After(time.Now()) {
				delete(f.rows, k)
			}
		}
		f.rebuildOrder()
	case strings.Contains(query, "OFFSET $1"):
		cap := args[0].(int)
		for len(f.order) > cap {
			delete(f.rows, f.order[0])
			f.order = f.order[1:]
		}
	default:
		return errors.New("fakeQuerier: unexpected SQL: " + query)
	}
	return nil
}

func (f *fakeQuerier) rebuildOrder() {
	var kept []string
	for _, k := range f.order {
		if _, ok := f.rows[k]; ok {
			kept = append(kept, k)
		}
	}
	f.order = kept
}

func (f *fakeQuerier) QueryRow(ctx context.Context, query string, args ...any) (map[string]any, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !strings.Contains(query, "SELECT status, body FROM idempotency_keys") {
		return nil, errors.New("fakeQuerier: unexpected SELECT: " + query)
	}
	r, ok := f.rows[args[0].(string)]
	if !ok || !r.expiresAt.After(time.Now()) {
		return nil, errors.New("sql: no rows in result set")
	}
	return map[string]any{"status": r.status, "body": r.body}, nil
}

// TestPostgresStoreFake: Put/Get round-trip and the cap, against
// the fake querier (runs without a database).
func TestPostgresStoreFake(t *testing.T) {
	fq := &fakeQuerier{rows: map[string]fakeRow{}}
	s := idempotency.NewPostgresStore(fq)
	s.MaxEntries = 3
	s.Put("k1", 200, []byte(`{"a":1}`))
	s.Put("k2", 200, []byte(`{"a":2}`))
	s.Put("k3", 200, []byte(`{"a":3}`))
	if status, body, ok := s.Get("k2"); !ok || status != 200 || string(body) != `{"a":2}` {
		t.Fatalf("get k2: %d %s %v", status, body, ok)
	}
	if _, _, ok := s.Get("missing"); ok {
		t.Fatal("missing key should miss")
	}
	s.Put("k4", 200, []byte(`{"a":4}`))
	if _, _, ok := s.Get("k1"); ok {
		t.Fatal("k1 should have been evicted past the cap of 3")
	}
	if _, _, ok := s.Get("k4"); !ok {
		t.Fatal("k4 should be present")
	}
}

// liveStores opens two Postgres-backed idempotency stores over two
// separate connections (the multi-replica shape). Skipped without
// DATABASE_URL.
func liveStores(t *testing.T) (*idempotency.PostgresStore, *idempotency.PostgresStore, *store.PostgresStore) {
	t.Helper()
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		t.Skip("no DATABASE_URL — live idempotency test not run")
	}
	ctx := context.Background()
	pg, err := store.OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatalf("open postgres: %v", err)
	}
	pg2, err := store.OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatalf("open postgres (second store): %v", err)
	}
	return idempotency.NewPostgresStore(pg.Querier()),
		idempotency.NewPostgresStore(pg2.Querier()), pg
}

// TestPostgresStoreLiveCrossReplica: a response Put on replica 1
// replays on replica 2 — the point of the shared store.
func TestPostgresStoreLiveCrossReplica(t *testing.T) {
	s1, s2, _ := liveStores(t)
	key := "live-xreplica-" + time.Now().Format("150405.000000000")
	s1.Put(key, 200, []byte(`{"lease_id":"l1"}`))
	status, body, ok := s2.Get(key)
	if !ok || status != 200 || string(body) != `{"lease_id":"l1"}` {
		t.Fatalf("cross-replica get: %d %s %v", status, body, ok)
	}
}

// TestPostgresStoreLiveCap: the table is capped — the oldest rows
// are pruned on Put.
func TestPostgresStoreLiveCap(t *testing.T) {
	s1, _, pg := liveStores(t)
	s1.MaxEntries = 3
	prefix := "live-cap-" + time.Now().Format("150405.000000000") + "-"
	for i := 0; i < 5; i++ {
		s1.Put(prefix+string(rune('a'+i)), 200, []byte(`{}`))
	}
	// The two oldest keys are gone; the three newest remain.
	for _, k := range []string{prefix + "a", prefix + "b"} {
		if _, _, ok := s1.Get(k); ok {
			t.Fatalf("key %s should have been pruned past the cap", k)
		}
	}
	for _, k := range []string{prefix + "c", prefix + "d", prefix + "e"} {
		if _, _, ok := s1.Get(k); !ok {
			t.Fatalf("key %s should still be present", k)
		}
	}
	_ = pg
}

// TestPostgresStoreLiveExpiry: an expired row never replays.
func TestPostgresStoreLiveExpiry(t *testing.T) {
	s1, _, pg := liveStores(t)
	key := "live-exp-" + time.Now().Format("150405.000000000")
	s1.Put(key, 200, []byte(`{}`))
	if err := pg.Querier().Exec(context.Background(),
		`UPDATE idempotency_keys SET expires_at = now() - interval '1 hour' WHERE key = $1`, key); err != nil {
		t.Fatalf("expire row: %v", err)
	}
	if _, _, ok := s1.Get(key); ok {
		t.Fatal("expired row should not replay")
	}
}
