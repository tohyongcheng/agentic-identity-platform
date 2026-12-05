package signals

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

// liveDSN derives the v1.3 live-test database (aip_test_v13) from
// DATABASE_URL, creating it when missing. Skips when DATABASE_URL
// is unset.
func liveDSN(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		t.Skip("no DATABASE_URL — live shared revocation test not run")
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

// TestSharedRevocationCacheAcrossReplicas: two caches over one
// Postgres (two "replicas") share revocation state — a record made
// through one is visible from the other, even from a cache that
// never saw the signal.
func TestSharedRevocationCacheAcrossReplicas(t *testing.T) {
	dsn := liveDSN(t)
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("open postgres: %v", err)
	}
	defer db.Close()
	if _, err := db.Exec(RevocationsDDL); err != nil {
		t.Fatalf("migrate revocations: %v", err)
	}
	backend := NewPostgresRevocationBackend(db)
	kind := "grant"
	id := fmt.Sprintf("grt-shared-%d", time.Now().UnixNano())

	a := NewSharedRevocationCache(backend)
	b := NewSharedRevocationCache(backend)
	// A third cache, created after the record, proves the state is
	// in the shared store and not in any process's memory.
	if a.Revoked(kind, id) || b.Revoked(kind, id) {
		t.Fatalf("grant revoked before any record")
	}
	if err := a.Record(context.Background(), kind, id, "ten1", "test revoke", time.Now()); err != nil {
		t.Fatalf("record: %v", err)
	}
	if !a.Revoked(kind, id) {
		t.Fatalf("recording replica does not see its own revocation")
	}
	if !b.Revoked(kind, id) {
		t.Fatalf("second replica does not see the revocation")
	}
	c := NewSharedRevocationCache(backend)
	if !c.Revoked(kind, id) {
		t.Fatalf("fresh cache (new replica) does not see the revocation")
	}
	if at, ok := c.RevokedAt(kind, id); !ok || at.IsZero() {
		t.Fatalf("RevokedAt = %v, %v, want a timestamp", at, ok)
	}
	// A different subject is still live.
	if c.Revoked(kind, id+"-other") {
		t.Fatalf("unrelated grant reported revoked")
	}
}

// TestSharedRevocationCacheConsume: the cache is a Hub consumer —
// Consume persists the signal so other replicas see it.
func TestSharedRevocationCacheConsume(t *testing.T) {
	dsn := liveDSN(t)
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("open postgres: %v", err)
	}
	defer db.Close()
	if _, err := db.Exec(RevocationsDDL); err != nil {
		t.Fatalf("migrate revocations: %v", err)
	}
	backend := NewPostgresRevocationBackend(db)
	a := NewSharedRevocationCache(backend)
	b := NewSharedRevocationCache(backend)
	id := fmt.Sprintf("ses-shared-%d", time.Now().UnixNano())
	ev := Event{
		Type:     EventTypeForKind("session"),
		Subject:  Subject{Kind: "session", ID: id, TenantID: "ten1"},
		Reason:   "test",
		Actor:    "control-plane",
		IssuedAt: time.Now(),
	}
	if err := a.Consume(context.Background(), ev); err != nil {
		t.Fatalf("consume: %v", err)
	}
	if !b.Revoked("session", id) {
		t.Fatalf("second replica does not see the consumed signal")
	}
}

// TestSharedRevocationCacheInProcessOnly: with a nil backend the
// cache behaves exactly like the in-process RevocationCache.
func TestSharedRevocationCacheInProcessOnly(t *testing.T) {
	c := NewSharedRevocationCache(nil)
	if c.Revoked("grant", "grt-x") {
		t.Fatalf("unrecorded grant reported revoked")
	}
	if err := c.Record(context.Background(), "grant", "grt-x", "ten1", "test", time.Now()); err != nil {
		t.Fatalf("record: %v", err)
	}
	if !c.Revoked("grant", "grt-x") {
		t.Fatalf("recorded grant not reported revoked")
	}
}
