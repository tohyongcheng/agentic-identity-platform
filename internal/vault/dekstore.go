// Shared DEK persistence (v1.4, spec §8A / docs/ha.md).
//
// v0.4e kept per-team DEKs in memory only, so two replicas — each
// with its own vault instance — could not decrypt each other's
// sealed refresh tokens: replica B had never seen replica A's DEK.
// v1.4 persists every DEK version, still wrapped under the master
// key, in a shared store (Postgres when DATABASE_URL is set), so any
// replica can load and decrypt a ciphertext sealed by another
// replica. The wrapped DEK is the only thing persisted; the master
// key never leaves the process, and a replica with the wrong master
// key fails closed (its unwrap of the stored DEK fails).
//
// The in-memory vault remains the local-mode default: with no
// DEKStore attached, behaviour is exactly v0.4e. Attach a store
// with NewWithStore; cmd/server does that for the Postgres store.
package vault

import (
	"sort"
	"strconv"
)

// StoredDEK is one persisted DEK version. Wrapped is the raw 32-byte
// DEK sealed with AES-256-GCM under the master key (the same bytes
// the in-memory vault keeps in dekVersion.Wrapped); it is never a
// plaintext key, and it is never returned by any API.
type StoredDEK struct {
	TenantID string
	TeamID   string
	Version  int
	Wrapped  []byte
	Retired  bool
}

// DEKStore is the persistence contract for wrapped DEKs. All methods
// are scope-scoped (tenant + team); no method ever sees a plaintext
// DEK or the master key.
//
// InsertDEK is insert-if-absent: when a row for the same
// (tenant, team, version) already exists it is a no-op success, so
// two replicas racing to create the same first DEK version cannot
// overwrite each other — the loser reloads and uses the winner's
// DEK (see Vault.currentDEK). UpdateDEK is an upsert of the wrapped
// value and retired flag for an existing version (used by rotation).
type DEKStore interface {
	LoadDEKs(tenantID, teamID string) ([]StoredDEK, error)
	LoadAllDEKs() ([]StoredDEK, error)
	InsertDEK(d StoredDEK) error
	UpdateDEK(d StoredDEK) error
	DeleteDEKs(tenantID, teamID string) (int, error)
	DeleteTenantDEKs(tenantID string) (int, error)
}

// dekScopeKey is the map key for one scope's versions in a store
// (also the Postgres dek_keys id, with "|" separators — Postgres
// TEXT cannot hold the "\x00" the in-memory map uses).
func dekStoreID(tenantID, teamID string, version int) string {
	return tenantID + "|" + teamID + "|" + strconv.Itoa(version)
}

// sortDEKs orders stored versions oldest first, matching the
// in-memory deks map layout.
func sortDEKs(in []StoredDEK) []StoredDEK {
	out := append([]StoredDEK(nil), in...)
	sort.Slice(out, func(i, j int) bool { return out[i].Version < out[j].Version })
	return out
}
