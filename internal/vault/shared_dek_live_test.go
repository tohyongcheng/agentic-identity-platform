// The live test is package vault_test (external): the vault package
// itself does not depend on store (DEKStore is an interface), and
// an internal test importing store would be an import cycle. The
// test wires the real PostgresDEKStore to prove the cross-replica
// path end to end against real Postgres 16.
package vault_test

import (
	"os"
	"testing"

	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
	"github.com/tohyongcheng/agentic-identity-platform/internal/vault"
)

const liveTestMaster = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// TestSharedDEKLiveTwoReplicas is the v1.4 proof: two Vault
// instances (two replicas) sharing one Postgres DEK store, same
// master key. Replica A seals a refresh token; replica B — which
// never held the DEK in memory — decrypts it. Skipped without
// DATABASE_URL. Uses a unique tenant id per run so it is safe on a
// shared test database (fresh DB per run is still recommended).
//
// The store import here is test-only: the vault package itself does
// not depend on store (DEKStore is an interface); the test wires
// the real PostgresDEKStore to prove the cross-replica path end to
// end against real Postgres 16.
func TestSharedDEKLiveTwoReplicas(t *testing.T) {
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		t.Skip("no DATABASE_URL — live shared-DEK test not run")
	}
	pg, err := store.OpenPostgres(t.Context(), dsn)
	if err != nil {
		t.Fatalf("open postgres: %v", err)
	}
	dekStore := pg.DEKStore()
	tenant := "tnt-shared-dek-live"
	_, _ = dekStore.DeleteTenantDEKs(tenant)

	a, err := vault.NewWithStore(liveTestMaster, dekStore)
	if err != nil {
		t.Fatal(err)
	}
	b, err := vault.NewWithStore(liveTestMaster, dekStore)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := a.EncryptRefreshFor(tenant, "team-a", "live-cross-replica-secret")
	if err != nil {
		t.Fatal(err)
	}
	got, err := b.DecryptRefreshFor(tenant, []string{"team-a"}, enc)
	if err != nil || got != "live-cross-replica-secret" {
		t.Fatalf("replica B must decrypt replica A's live ciphertext: %q %v", got, err)
	}
	// Rotation by A, decrypt of the old value by B, new seal by B.
	old := enc
	if ver, err := a.RotateTeamDEK(tenant, "team-a"); err != nil || ver != 2 {
		t.Fatalf("live rotate must create version 2, got %d %v", ver, err)
	}
	if got, err := b.DecryptRefreshFor(tenant, []string{"team-a"}, old); err != nil || got != "live-cross-replica-secret" {
		t.Fatalf("replica B must decrypt pre-rotation live ciphertext: %q %v", got, err)
	}
	after, err := b.EncryptRefreshFor(tenant, "team-a", "live-after-rotation")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := a.DecryptRefreshFor(tenant, []string{"team-a"}, after); err != nil || got != "live-after-rotation" {
		t.Fatalf("replica A must decrypt replica B's post-rotation live ciphertext: %q %v", got, err)
	}
	// Wrong master key fails closed against the live store.
	wrong, _ := vault.NewWithStore("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210", dekStore)
	if _, err := wrong.DecryptRefreshFor(tenant, []string{"team-a"}, after); err == nil {
		t.Fatal("wrong-master replica must not decrypt live ciphertexts")
	}
	// Shredding by B crypto-shreds for A too.
	if n := b.ShredTeamKeys(tenant, "team-a"); n == 0 {
		t.Fatal("live shred must report destroyed DEK versions")
	}
	if _, err := a.DecryptRefreshFor(tenant, []string{"team-a"}, after); err == nil {
		t.Fatal("shredded live value must not decrypt on replica A")
	}
	_, _ = dekStore.DeleteTenantDEKs(tenant)
}
