// PostgresDEKStore — the shared DEK store for multi-replica
// deployments (v1.4). It implements vault.DEKStore on top of the
// same RowQuerier the PostgresStore uses, so it works against the
// real *sql.DB and the FakeQuerier in tests.
//
// Table (see MigrationDDL in postgres.go):
//
//	dek_keys (id TEXT PRIMARY KEY, tenant_id, team_id, version,
//	          wrapped BYTEA, retired BOOLEAN)
//
// The id is tenant|team|version ("|" — Postgres TEXT cannot hold
// the "\x00" the in-memory vault uses as a scope separator).
// Only wrapped DEKs are stored: the raw DEK and the master key
// never reach this table. A replica with the wrong master key
// loads the rows fine but its unwrap fails — fail closed.
package store

import (
	"context"
	"fmt"

	"github.com/tohyongcheng/agentic-identity-platform/internal/vault"
)

// PostgresDEKStore persists wrapped DEKs in Postgres.
type PostgresDEKStore struct {
	q RowQuerier
}

// NewPostgresDEKStore builds a DEK store over a RowQuerier. The
// caller must have run Migrate (OpenPostgres does) so dek_keys
// exists.
func NewPostgresDEKStore(q RowQuerier) *PostgresDEKStore { return &PostgresDEKStore{q: q} }

var _ vault.DEKStore = (*PostgresDEKStore)(nil)

func (s *PostgresDEKStore) ctx() context.Context { return context.Background() }

func bytesVal(m map[string]any, k string) []byte {
	switch v := m[k].(type) {
	case []byte:
		return v
	case string:
		return []byte(v)
	default:
		return nil
	}
}

func dekFromRow(row map[string]any) vault.StoredDEK {
	return vault.StoredDEK{
		TenantID: strVal(row, "tenant_id"), TeamID: strVal(row, "team_id"),
		Version: intVal(row, "version"), Wrapped: bytesVal(row, "wrapped"),
		Retired: boolVal(row, "retired"),
	}
}

const dekCols = `id, tenant_id, team_id, version, wrapped, retired`

// dekID builds the dek_keys primary key. Exported for tests that
// seed rows directly.
func dekID(tenantID, teamID string, version int) string {
	return fmt.Sprintf("%s|%s|%d", tenantID, teamID, version)
}

func (s *PostgresDEKStore) LoadDEKs(tenantID, teamID string) ([]vault.StoredDEK, error) {
	rows, err := s.q.Query(s.ctx(),
		`SELECT `+dekCols+` FROM dek_keys WHERE tenant_id=$1 AND team_id=$2 ORDER BY version`,
		tenantID, teamID)
	if err != nil {
		return nil, err
	}
	out := make([]vault.StoredDEK, 0, len(rows))
	for _, row := range rows {
		out = append(out, dekFromRow(row))
	}
	return out, nil
}

func (s *PostgresDEKStore) LoadAllDEKs() ([]vault.StoredDEK, error) {
	rows, err := s.q.Query(s.ctx(),
		`SELECT `+dekCols+` FROM dek_keys ORDER BY tenant_id, team_id, version`)
	if err != nil {
		return nil, err
	}
	out := make([]vault.StoredDEK, 0, len(rows))
	for _, row := range rows {
		out = append(out, dekFromRow(row))
	}
	return out, nil
}

// InsertDEK inserts a DEK version if absent; an existing row for
// the same (tenant, team, version) is left untouched (ON CONFLICT
// DO NOTHING) — the insert-if-absent that makes concurrent DEK
// creation by two replicas safe. The vault reloads after insert
// and uses whichever DEK won.
func (s *PostgresDEKStore) InsertDEK(d vault.StoredDEK) error {
	return s.q.Exec(s.ctx(),
		`INSERT INTO dek_keys (id, tenant_id, team_id, version, wrapped, retired) VALUES ($1,$2,$3,$4,$5,$6)
		 ON CONFLICT (id) DO NOTHING`,
		dekID(d.TenantID, d.TeamID, d.Version), d.TenantID, d.TeamID, d.Version, d.Wrapped, d.Retired)
}

// UpdateDEK upserts the wrapped value and retired flag for a DEK
// version (used by rotation and master re-wrap).
func (s *PostgresDEKStore) UpdateDEK(d vault.StoredDEK) error {
	return s.q.Exec(s.ctx(),
		`INSERT INTO dek_keys (id, tenant_id, team_id, version, wrapped, retired) VALUES ($1,$2,$3,$4,$5,$6)
		 ON CONFLICT (id) DO UPDATE SET wrapped=EXCLUDED.wrapped, retired=EXCLUDED.retired`,
		dekID(d.TenantID, d.TeamID, d.Version), d.TenantID, d.TeamID, d.Version, d.Wrapped, d.Retired)
}

// DeleteDEKs deletes every DEK version for a scope and returns how
// many were deleted. RowQuerier.Exec reports no row count, so the
// count comes from a load first — it is informational (shredding
// is verified by decrypt failing afterwards, not by the count).
func (s *PostgresDEKStore) DeleteDEKs(tenantID, teamID string) (int, error) {
	existing, err := s.LoadDEKs(tenantID, teamID)
	if err != nil {
		return 0, err
	}
	if err := s.q.Exec(s.ctx(),
		`DELETE FROM dek_keys WHERE tenant_id=$1 AND team_id=$2`, tenantID, teamID); err != nil {
		return 0, err
	}
	return len(existing), nil
}

// DeleteTenantDEKs deletes every DEK version for a tenant (all
// teams plus the tenant-level key) and returns how many were deleted.
func (s *PostgresDEKStore) DeleteTenantDEKs(tenantID string) (int, error) {
	existing, err := s.LoadAllDEKs()
	if err != nil {
		return 0, err
	}
	n := 0
	for _, d := range existing {
		if d.TenantID == tenantID {
			n++
		}
	}
	if err := s.q.Exec(s.ctx(),
		`DELETE FROM dek_keys WHERE tenant_id=$1`, tenantID); err != nil {
		return 0, err
	}
	return n, nil
}
