package ratelimit

import (
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/redis/go-redis/v9"
)

// liveDSN derives the v1.3 live-test database (aip_test_v13) from
// DATABASE_URL, creating it when missing. Skips when DATABASE_URL
// is unset.
func liveDSN(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		t.Skip("no DATABASE_URL — live shared-limiter test not run")
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatalf("parse DATABASE_URL: %v", err)
	}
	u.Path = "/aip_test_v13"
	admin, _ := url.Parse(dsn)
	admin.Path = "/postgres"
	adb, err := sql.Open("pgx", admin.String())
	if err != nil {
		t.Fatalf("open postgres admin db: %v", err)
	}
	defer adb.Close()
	if _, err := adb.Exec("CREATE DATABASE aip_test_v13"); err != nil && !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("create aip_test_v13: %v", err)
	}
	return u.String()
}

// livePostgresDB opens the test Postgres and runs the v1.3 DDL.
// It uses a dedicated aip_test_v13 database (derived from
// DATABASE_URL), not aip_test: these tests seed arbitrary rows,
// and the store conformance test requires a fresh aip_test.
// Skips when DATABASE_URL is unset.
func livePostgresDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := liveDSN(t)
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("open postgres: %v", err)
	}
	if _, err := db.Exec(RateLimitBucketsDDL); err != nil {
		t.Fatalf("migrate rate_limit_buckets: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// TestPostgresLimiterSharedAcrossReplicas: two limiter instances
// over one Postgres (two "replicas") share one bucket — a burst
// of 5 allows exactly 5 calls in total, not 5 per replica.
func TestPostgresLimiterSharedAcrossReplicas(t *testing.T) {
	db := livePostgresDB(t)
	key := fmt.Sprintf("test-shared-%d", time.Now().UnixNano())
	a := NewPostgresLimiter(db)
	b := NewPostgresLimiter(db)
	// 6/min refills once per 10s: even a slow full-suite run
	// cannot refill a 6th token mid-test (the refill behaviour
	// itself is covered by TestPostgresLimiterRefills).
	lim := Limit{PerMinute: 6, Burst: 5}

	// 20 concurrent attempts across both replicas.
	var wg sync.WaitGroup
	allowed := make(chan bool, 20)
	for i := 0; i < 10; i++ {
		wg.Add(2)
		go func() { defer wg.Done(); ok, _ := a.Allow(key, lim); allowed <- ok }()
		go func() { defer wg.Done(); ok, _ := b.Allow(key, lim); allowed <- ok }()
	}
	wg.Wait()
	close(allowed)
	n := 0
	for ok := range allowed {
		if ok {
			n++
		}
	}
	if n != 5 {
		t.Fatalf("shared bucket allowed %d calls, want exactly 5 (burst)", n)
	}
	// Both replicas now see the bucket empty.
	if ok, _ := a.Allow(key, lim); ok {
		t.Fatalf("replica A allowed a 6th call")
	}
	if ok, _ := b.Allow(key, lim); ok {
		t.Fatalf("replica B allowed a 6th call")
	}
	// Remaining agrees across replicas.
	if r := b.Remaining(key, lim); r > 0.5 {
		t.Fatalf("replica B remaining = %v, want ~0", r)
	}
}

// TestPostgresLimiterRefills: a denied bucket refills over time.
func TestPostgresLimiterRefills(t *testing.T) {
	db := livePostgresDB(t)
	key := fmt.Sprintf("test-refill-%d", time.Now().UnixNano())
	l := NewPostgresLimiter(db)
	// 120/min refills 2/s; burst 1.
	lim := Limit{PerMinute: 120, Burst: 1}
	if ok, _ := l.Allow(key, lim); !ok {
		t.Fatalf("first call denied")
	}
	if ok, _ := l.Allow(key, lim); ok {
		t.Fatalf("second immediate call allowed")
	}
	time.Sleep(600 * time.Millisecond)
	if ok, _ := l.Allow(key, lim); !ok {
		t.Fatalf("call after 600ms refill denied (120/min = 2/s)")
	}
}

// TestPostgresLimiterUnlimited: a zero rate means no limit.
func TestPostgresLimiterUnlimited(t *testing.T) {
	db := livePostgresDB(t)
	key := fmt.Sprintf("test-unlim-%d", time.Now().UnixNano())
	l := NewPostgresLimiter(db)
	for i := 0; i < 3; i++ {
		if ok, _ := l.Allow(key, Limit{}); !ok {
			t.Fatalf("unlimited call %d denied", i)
		}
	}
}

// liveRedisClient dials the test Redis (AIP_REDIS_ADDR, default
// 127.0.0.1:6379). Skips when unreachable.
func liveRedisClient(t *testing.T) *redis.Client {
	t.Helper()
	addr := os.Getenv("AIP_REDIS_ADDR")
	if addr == "" {
		addr = "127.0.0.1:6379"
	}
	c := redis.NewClient(&redis.Options{Addr: addr})
	if err := c.Ping(t.Context()).Err(); err != nil {
		t.Skipf("no Redis at %s — live Redis limiter test not run (%v)", addr, err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// TestRedisLimiterSharedAcrossReplicas: same shared-bucket
// property as Postgres, over Redis.
func TestRedisLimiterSharedAcrossReplicas(t *testing.T) {
	c := liveRedisClient(t)
	key := fmt.Sprintf("test-redis-shared-%d", time.Now().UnixNano())
	a := NewRedisLimiterWithClient(c)
	b := NewRedisLimiterWithClient(c)
	// 6/min: see the Postgres test — no mid-test refill.
	lim := Limit{PerMinute: 6, Burst: 5}

	var wg sync.WaitGroup
	allowed := make(chan bool, 20)
	for i := 0; i < 10; i++ {
		wg.Add(2)
		go func() { defer wg.Done(); ok, _ := a.Allow(key, lim); allowed <- ok }()
		go func() { defer wg.Done(); ok, _ := b.Allow(key, lim); allowed <- ok }()
	}
	wg.Wait()
	close(allowed)
	n := 0
	for ok := range allowed {
		if ok {
			n++
		}
	}
	if n != 5 {
		t.Fatalf("shared Redis bucket allowed %d calls, want exactly 5 (burst)", n)
	}
	if ok, _ := a.Allow(key, lim); ok {
		t.Fatalf("replica A allowed a 6th call")
	}
	if ok, _ := b.Allow(key, lim); ok {
		t.Fatalf("replica B allowed a 6th call")
	}
	if r := b.Remaining(key, lim); r > 0.5 {
		t.Fatalf("replica B remaining = %v, want ~0", r)
	}
}

// TestRedisLimiterRefills: the Redis bucket refills over time.
func TestRedisLimiterRefills(t *testing.T) {
	c := liveRedisClient(t)
	key := fmt.Sprintf("test-redis-refill-%d", time.Now().UnixNano())
	l := NewRedisLimiterWithClient(c)
	lim := Limit{PerMinute: 120, Burst: 1}
	if ok, _ := l.Allow(key, lim); !ok {
		t.Fatalf("first call denied")
	}
	if ok, _ := l.Allow(key, lim); ok {
		t.Fatalf("second immediate call allowed")
	}
	time.Sleep(600 * time.Millisecond)
	if ok, _ := l.Allow(key, lim); !ok {
		t.Fatalf("call after 600ms refill denied")
	}
}
