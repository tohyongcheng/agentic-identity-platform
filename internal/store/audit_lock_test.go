package store

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestAuditAdvisoryLock (v1.0): AuditAppendErr takes a per-tenant
// advisory lock before inserting, so two replicas can never
// interleave one tenant's hash chain. Verified against the fake
// querier by statement order.
func TestAuditAdvisoryLock(t *testing.T) {
	fq := NewFakeQuerier()
	s := NewPostgresStoreWithQuerier(fq)
	now := time.Now()
	if err := s.AuditAppendErr(&AuditEvent{ID: "e1", Timestamp: now, TenantID: "tnt-a", Actor: "a", Action: "exchange", Decision: "allow"}); err != nil {
		t.Fatalf("AuditAppendErr: %v", err)
	}
	joined := strings.Join(fq.ExecLog, "\n")
	lockIdx := strings.Index(joined, "pg_advisory_xact_lock")
	insertIdx := strings.Index(joined, "INSERT INTO audit")
	if lockIdx < 0 {
		t.Fatalf("no advisory lock statement emitted:\n%s", joined)
	}
	if insertIdx < 0 || lockIdx > insertIdx {
		t.Fatalf("lock must precede the audit INSERT:\n%s", joined)
	}
	if !strings.Contains(joined, "tnt-a") {
		t.Fatal("advisory lock must be keyed by tenant id")
	}
	if got := s.AuditList("tnt-a", 10); len(got) != 1 || got[0].ID != "e1" {
		t.Fatalf("audit row missing after locked append, got %+v", got)
	}
}

// TestAuditAdvisoryLockFailureAbortsInsert: when the lock fails, no
// audit row is written — a failed append never leaves a half-written
// chain link.
func TestAuditAdvisoryLockFailureAbortsInsert(t *testing.T) {
	fq := NewFakeQuerier()
	s := NewPostgresStoreWithQuerier(fq)
	fq.FailNext = errors.New("simulated lock failure")
	err := s.AuditAppendErr(&AuditEvent{ID: "e1", Timestamp: time.Now(), TenantID: "tnt-a", Actor: "a", Action: "exchange", Decision: "allow"})
	if err == nil {
		t.Fatal("lock failure did not error")
	}
	if got := s.AuditList("tnt-a", 10); len(got) != 0 {
		t.Fatalf("failed append wrote a row: %+v", got)
	}
}

// TestAuditAdvisoryLockLive runs concurrent appends against a real
// Postgres (when DATABASE_URL is set) from two separate stores —
// the multi-replica shape — and verifies every event lands exactly
// once. Skipped without DATABASE_URL.
func TestAuditAdvisoryLockLive(t *testing.T) {
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		t.Skip("no DATABASE_URL — live advisory-lock test not run")
	}
	ctx := context.Background()
	s1, err := OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatalf("open postgres: %v", err)
	}
	s2, err := OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatalf("open postgres (second store): %v", err)
	}
	// The test database must be empty; the live conformance test
	// documents the fresh-DB requirement (see docs/postgres.md).
	tenant := "tnt-lock-live"
	var wg sync.WaitGroup
	var errs []error
	var mu sync.Mutex
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			st := s1
			if n == 1 {
				st = s2
			}
			for j := 0; j < 10; j++ {
				e := &AuditEvent{ID: "lock-" + string(rune('a'+n)) + "-" + string(rune('0'+j)), Timestamp: time.Now(), TenantID: tenant, Actor: "a", Action: "exchange", Decision: "allow"}
				if err := st.AuditAppendErr(e); err != nil {
					mu.Lock()
					errs = append(errs, err)
					mu.Unlock()
				}
			}
		}(i)
	}
	wg.Wait()
	if len(errs) != 0 {
		t.Fatalf("concurrent appends errored: %v", errs)
	}
	got := s1.AuditList(tenant, 100)
	if len(got) != 20 {
		t.Fatalf("want 20 locked appends, got %d", len(got))
	}
}
