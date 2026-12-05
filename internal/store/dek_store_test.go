package store

import (
	"context"
	"os"
	"testing"

	"github.com/tohyongcheng/agentic-identity-platform/internal/vault"
)

// PostgresDEKStore over the fake querier: statement text, argument
// binding, insert-if-absent, and tenant/team scoping.
func TestPostgresDEKStoreFake(t *testing.T) {
	fq := NewFakeQuerier()
	s := NewPostgresDEKStore(fq)
	ctx := context.Background()
	_ = ctx

	// Insert two versions for team-a and one for team-b.
	if err := s.InsertDEK(vault.StoredDEK{TenantID: "tnt", TeamID: "team-a", Version: 1, Wrapped: []byte("wrapped-v1")}); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertDEK(vault.StoredDEK{TenantID: "tnt", TeamID: "team-a", Version: 2, Wrapped: []byte("wrapped-v2"), Retired: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertDEK(vault.StoredDEK{TenantID: "tnt", TeamID: "team-b", Version: 1, Wrapped: []byte("wrapped-b1")}); err != nil {
		t.Fatal(err)
	}
	// Insert-if-absent: re-inserting version 1 must NOT overwrite.
	if err := s.InsertDEK(vault.StoredDEK{TenantID: "tnt", TeamID: "team-a", Version: 1, Wrapped: []byte("attacker-wrapped")}); err != nil {
		t.Fatal(err)
	}
	got, err := s.LoadDEKs("tnt", "team-a")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 DEK versions for team-a, got %d", len(got))
	}
	if string(got[0].Wrapped) != "wrapped-v1" {
		t.Fatalf("re-insert must not overwrite the winner, got %q", got[0].Wrapped)
	}
	if !got[1].Retired {
		t.Fatal("version 2 must load as retired")
	}
	// Team scoping: team-b sees only its own row.
	gotB, err := s.LoadDEKs("tnt", "team-b")
	if err != nil || len(gotB) != 1 || string(gotB[0].Wrapped) != "wrapped-b1" {
		t.Fatalf("team-b load wrong: %v %v", gotB, err)
	}
	// UpdateDEK upserts wrapped + retired.
	if err := s.UpdateDEK(vault.StoredDEK{TenantID: "tnt", TeamID: "team-a", Version: 1, Wrapped: []byte("rewrapped-v1"), Retired: true}); err != nil {
		t.Fatal(err)
	}
	got, _ = s.LoadDEKs("tnt", "team-a")
	if string(got[0].Wrapped) != "rewrapped-v1" || !got[0].Retired {
		t.Fatalf("update did not persist: %+v", got[0])
	}
	// LoadAllDEKs sees every scope.
	all, err := s.LoadAllDEKs()
	if err != nil || len(all) != 3 {
		t.Fatalf("LoadAllDEKs must return 3 rows, got %d %v", len(all), err)
	}
	// DeleteDEKs removes only that team's rows and reports the count.
	n, err := s.DeleteDEKs("tnt", "team-a")
	if err != nil || n != 2 {
		t.Fatalf("DeleteDEKs must remove 2 rows, got %d %v", n, err)
	}
	if got, _ := s.LoadDEKs("tnt", "team-a"); len(got) != 0 {
		t.Fatalf("team-a rows must be gone, got %d", len(got))
	}
	if got, _ := s.LoadDEKs("tnt", "team-b"); len(got) != 1 {
		t.Fatal("team-b rows must survive a team-a delete")
	}
	// DeleteTenantDEKs removes the rest of the tenant.
	n, err = s.DeleteTenantDEKs("tnt")
	if err != nil || n != 1 {
		t.Fatalf("DeleteTenantDEKs must remove 1 row, got %d %v", n, err)
	}
	if all, _ := s.LoadAllDEKs(); len(all) != 0 {
		t.Fatalf("all DEK rows must be gone, got %d", len(all))
	}
}

// TestPostgresDEKStoreLive runs the DEK store against a real
// Postgres 16 when DATABASE_URL is set. Skipped without one. It
// uses a unique tenant id per run so it is safe on a shared test
// database (fresh DB per run is still recommended — see
// docs/postgres.md).
func TestPostgresDEKStoreLive(t *testing.T) {
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		t.Skip("no DATABASE_URL — live Postgres DEK store test not run")
	}
	ctx := context.Background()
	pg, err := OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatalf("open postgres: %v", err)
	}
	s := pg.DEKStore()
	tenant := "tnt-dek-live"
	// Clean any leftovers from a previous run of this test.
	_, _ = s.DeleteTenantDEKs(tenant)

	w1 := []byte("live-wrapped-v1-0123456789abcdef")
	w2 := []byte("live-wrapped-v2-0123456789abcdef")
	if err := s.InsertDEK(vault.StoredDEK{TenantID: tenant, TeamID: "team-a", Version: 1, Wrapped: w1}); err != nil {
		t.Fatal(err)
	}
	// Insert-if-absent against real Postgres: a second insert for
	// the same version must not overwrite (ON CONFLICT DO NOTHING).
	if err := s.InsertDEK(vault.StoredDEK{TenantID: tenant, TeamID: "team-a", Version: 1, Wrapped: []byte("attacker")}); err != nil {
		t.Fatal(err)
	}
	got, err := s.LoadDEKs(tenant, "team-a")
	if err != nil || len(got) != 1 || string(got[0].Wrapped) != string(w1) {
		t.Fatalf("live load after conflicting insert wrong: %v %v", got, err)
	}
	if err := s.InsertDEK(vault.StoredDEK{TenantID: tenant, TeamID: "team-a", Version: 2, Wrapped: w2, Retired: false}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateDEK(vault.StoredDEK{TenantID: tenant, TeamID: "team-a", Version: 1, Wrapped: []byte("live-rewrapped-v1"), Retired: true}); err != nil {
		t.Fatal(err)
	}
	got, err = s.LoadDEKs(tenant, "team-a")
	if err != nil || len(got) != 2 || string(got[0].Wrapped) != "live-rewrapped-v1" || !got[0].Retired {
		t.Fatalf("live update wrong: %+v %v", got, err)
	}
	all, err := s.LoadAllDEKs()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, d := range all {
		if d.TenantID == tenant {
			found = true
		}
	}
	if !found {
		t.Fatal("LoadAllDEKs must include this tenant's rows")
	}
	n, err := s.DeleteDEKs(tenant, "team-a")
	if err != nil || n != 2 {
		t.Fatalf("live delete must remove 2 rows, got %d %v", n, err)
	}
	if got, _ := s.LoadDEKs(tenant, "team-a"); len(got) != 0 {
		t.Fatal("live rows must be gone after delete")
	}
}
