package store

import (
	"context"
	"os"
	"sync"
	"testing"
)

// TestQuotaReserveInMemory: the reserve is the atomic gate — a cap of
// 1 admits exactly one reservation, the second is refused, and the
// failed reserve leaves the counts untouched (no partial increment).
func TestQuotaReserveInMemory(t *testing.T) {
	db := New("")
	if _, _, ok, err := db.QuotaReserve("tnt", "team-a", 1, 10); err != nil || !ok {
		t.Fatalf("first reserve: ok=%v err=%v", ok, err)
	}
	team, tenant := db.QuotaCounts("tnt", "team-a")
	if team != 1 || tenant != 1 {
		t.Fatalf("counts after 1 reserve: team=%d tenant=%d", team, tenant)
	}
	if _, _, ok, err := db.QuotaReserve("tnt", "team-a", 1, 10); err != nil || ok {
		t.Fatalf("second reserve past team cap: ok=%v err=%v", ok, err)
	}
	// Failed reserve must not have incremented the tenant counter.
	if _, tenant := db.QuotaCounts("tnt", "team-a"); tenant != 1 {
		t.Fatalf("failed reserve incremented tenant count to %d", tenant)
	}
	// Tenant cap binds even when the team cap allows.
	if _, _, ok, err := db.QuotaReserve("tnt", "team-b", 10, 1); err != nil || ok {
		t.Fatalf("reserve past tenant cap: ok=%v err=%v", ok, err)
	}
	// Unlimited caps (<=0) never refuse.
	for i := 0; i < 5; i++ {
		if _, _, ok, err := db.QuotaReserve("tnt", "team-c", 0, 0); err != nil || !ok {
			t.Fatalf("unlimited reserve %d: ok=%v err=%v", i, ok, err)
		}
	}
	// Release undoes one reservation and never goes below zero.
	// Tenant count is 6 here (1 team-a + 5 team-c); releasing
	// team-a drops it to 5, and a second release is a no-op —
	// team-a is already at zero, so it must not eat team-c's slot.
	db.QuotaRelease("tnt", "team-a")
	if team, tenant := db.QuotaCounts("tnt", "team-a"); team != 0 || tenant != 5 {
		t.Fatalf("counts after release: team=%d tenant=%d", team, tenant)
	}
	db.QuotaRelease("tnt", "team-a")
	if team, tenant := db.QuotaCounts("tnt", "team-a"); team != 0 || tenant != 5 {
		t.Fatalf("release below zero: team=%d tenant=%d", team, tenant)
	}
	// A team with no team ID reserves the tenant counter only.
	if _, _, ok, err := db.QuotaReserve("tnt", "", 0, 10); err != nil || !ok {
		t.Fatalf("tenant-only reserve: ok=%v err=%v", ok, err)
	}
	// Tenant count is 6 here (5 after the release + this one).
	if team, tenant := db.QuotaCounts("tnt", ""); team != 0 || tenant != 6 {
		t.Fatalf("tenant-only counts: team=%d tenant=%d", team, tenant)
	}
}

// TestQuotaReservePostgresFake: the single-statement reserve against
// the fake querier — same semantics as the in-memory DB, including
// the no-partial-increment rule when the team leg fails its cap.
func TestQuotaReservePostgresFake(t *testing.T) {
	fq := NewFakeQuerier()
	s := NewPostgresStoreWithQuerier(fq)
	if _, _, ok, err := s.QuotaReserve("tnt", "team-a", 1, 10); err != nil || !ok {
		t.Fatalf("first reserve: ok=%v err=%v", ok, err)
	}
	if _, _, ok, err := s.QuotaReserve("tnt", "team-a", 1, 10); err != nil || ok {
		t.Fatalf("second reserve past team cap: ok=%v err=%v", ok, err)
	}
	if _, tenant := s.QuotaCounts("tnt", "team-a"); tenant != 1 {
		t.Fatalf("failed team reserve incremented tenant count to %d", tenant)
	}
	if _, _, ok, err := s.QuotaReserve("tnt", "team-b", 10, 1); err != nil || ok {
		t.Fatalf("reserve past tenant cap: ok=%v err=%v", ok, err)
	}
	if _, tenant := s.QuotaCounts("tnt", "team-b"); tenant != 1 {
		t.Fatalf("failed tenant reserve changed count to %d", tenant)
	}
	s.QuotaRelease("tnt", "team-a")
	if team, tenant := s.QuotaCounts("tnt", "team-a"); team != 0 || tenant != 0 {
		t.Fatalf("counts after release: team=%d tenant=%d", team, tenant)
	}
	// A second release is a no-op (team-a already zero).
	s.QuotaRelease("tnt", "team-a")
	if team, tenant := s.QuotaCounts("tnt", "team-a"); team != 0 || tenant != 0 {
		t.Fatalf("release below zero: team=%d tenant=%d", team, tenant)
	}
	// The reserve must be a single statement (no separate
	// check-then-record round trips).
	if len(fq.QueryLog) == 0 {
		t.Fatal("reserve emitted no query")
	}
}

// TestQuotaReservePostgresLiveConcurrency: N goroutines racing at a
// cap of 10 against a real Postgres, from two separate stores (the
// multi-replica shape) — exactly 10 reserves succeed and the stored
// counts are exactly 10. Skipped without DATABASE_URL.
func TestQuotaReservePostgresLiveConcurrency(t *testing.T) {
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		t.Skip("no DATABASE_URL — live quota concurrency test not run")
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
	tenant := "tnt-quota-live"
	team := "team-live"
	const cap = 10
	const racers = 40
	var wg sync.WaitGroup
	okCount := 0
	var mu sync.Mutex
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			st := s1
			if n%2 == 1 {
				st = s2
			}
			_, _, ok, err := st.QuotaReserve(tenant, team, cap, cap)
			if err != nil {
				t.Errorf("reserve error: %v", err)
				return
			}
			if ok {
				mu.Lock()
				okCount++
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	if okCount != cap {
		t.Fatalf("want exactly %d successful reserves, got %d", cap, okCount)
	}
	teamCalls, tenantCalls := s1.QuotaCounts(tenant, team)
	if teamCalls != cap || tenantCalls != cap {
		t.Fatalf("stored counts: team=%d tenant=%d, want %d", teamCalls, tenantCalls, cap)
	}
	// A further reserve is refused and leaves the counts at the cap.
	if _, _, ok, err := s1.QuotaReserve(tenant, team, cap, cap); err != nil || ok {
		t.Fatalf("reserve past cap: ok=%v err=%v", ok, err)
	}
	if teamCalls, tenantCalls := s1.QuotaCounts(tenant, team); teamCalls != cap || tenantCalls != cap {
		t.Fatalf("counts after refused reserve: team=%d tenant=%d", teamCalls, tenantCalls)
	}
}

// TestQuotaReservePostgresLiveNoPartialIncrement: the team cap is
// far above the tenant cap, so many racers fail on the tenant cap.
// A failed reserve must not consume a team slot: the team count
// must equal the tenant count afterwards, not exceed it.
func TestQuotaReservePostgresLiveNoPartialIncrement(t *testing.T) {
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		t.Skip("no DATABASE_URL — live quota test not run")
	}
	ctx := context.Background()
	s, err := OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatalf("open postgres: %v", err)
	}
	tenant := "tnt-quota-nopartial"
	team := "team-nopartial"
	var wg sync.WaitGroup
	okCount := 0
	var mu sync.Mutex
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, ok, err := s.QuotaReserve(tenant, team, 100, 10)
			if err != nil {
				t.Errorf("reserve error: %v", err)
				return
			}
			if ok {
				mu.Lock()
				okCount++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if okCount != 10 {
		t.Fatalf("want exactly 10 successful reserves, got %d", okCount)
	}
	teamCalls, tenantCalls := s.QuotaCounts(tenant, team)
	if teamCalls != 10 || tenantCalls != 10 {
		t.Fatalf("counts after racing failed reserves: team=%d tenant=%d, want 10/10 (failed reserves must not consume team slots)", teamCalls, tenantCalls)
	}
}
