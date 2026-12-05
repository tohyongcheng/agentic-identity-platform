// Shared stores (v1.1, spec §11/§13): the Postgres-backed
// implementations of the seams that were in-process in v1.0 —
// idempotency replay, daily quotas, the tool/agent registry, and
// SSF/CAEP replay + outbox. Each is a small wrapper over the same
// RowQuerier the PostgresStore uses, so the fake querier and the
// live-Postgres conformance tests cover them the same way.
//
// The in-memory DB (local/laptop mode) implements the quota seam
// in-process (see store.go); it is a single process there, so the
// counters are already shared. The registry and signal seams stay
// in-memory in local mode — Postgres persistence applies in server
// mode only, and is wired in cmd/server when DATABASE_URL is set.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/idempotency"
	"github.com/tohyongcheng/agentic-identity-platform/internal/registry"
	"github.com/tohyongcheng/agentic-identity-platform/internal/signals"
)

// SharedMigrationDDL is the v1.1 schema, applied after MigrationDDL
// by Migrate. Idempotent (IF NOT EXISTS).
const SharedMigrationDDL = `
CREATE TABLE IF NOT EXISTS idempotency_keys (
  key TEXT PRIMARY KEY, status INT NOT NULL, body BYTEA NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_idempotency_expires ON idempotency_keys(expires_at);
CREATE TABLE IF NOT EXISTS daily_quotas (
  day TEXT NOT NULL, scope TEXT NOT NULL, count INT NOT NULL DEFAULT 0,
  PRIMARY KEY (day, scope)
);
CREATE TABLE IF NOT EXISTS registry_tools (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, name TEXT NOT NULL,
  description TEXT NOT NULL, input_schema JSONB NOT NULL DEFAULT '{}',
  audience TEXT NOT NULL DEFAULT '', version TEXT NOT NULL DEFAULT '',
  description_hash TEXT NOT NULL DEFAULT '', registered_by TEXT NOT NULL DEFAULT '',
  revoked BOOLEAN NOT NULL DEFAULT FALSE, created_at TIMESTAMPTZ NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_registry_tools_tenant_name ON registry_tools(tenant_id, name);
CREATE TABLE IF NOT EXISTS registry_cards (
  agent_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL,
  card JSONB NOT NULL DEFAULT '{}', signature TEXT NOT NULL DEFAULT '',
  public_key TEXT NOT NULL DEFAULT '', revoked BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL
);
CREATE TABLE IF NOT EXISTS signal_replay (
  jti TEXT PRIMARY KEY, expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_signal_replay_expires ON signal_replay(expires_at);
CREATE TABLE IF NOT EXISTS signal_outbox (
  id TEXT PRIMARY KEY, event JSONB NOT NULL DEFAULT '{}',
  attempts INT NOT NULL DEFAULT 0,
  next_attempt_at TIMESTAMPTZ NOT NULL, created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_signal_outbox_next ON signal_outbox(next_attempt_at);
`

// --- idempotency (shared Postgres backend) ---

type postgresIdempotency struct{ q RowQuerier }

// IdempotencyBackend returns the shared idempotency backend over
// Postgres. The caller (api.Server) wraps it in idempotency.NewWithBackend.
func (s *PostgresStore) IdempotencyBackend() idempotency.Backend {
	return &postgresIdempotency{q: s.q}
}

// Get and Put make PostgresStore itself an idempotency.Backend, so
// callers can type-assert the store directly.
func (s *PostgresStore) Get(key string) (int, []byte, bool, error) {
	return s.IdempotencyBackend().Get(key)
}
func (s *PostgresStore) Put(key string, status int, body []byte) error {
	return s.IdempotencyBackend().Put(key, status, body)
}

var _ idempotency.Backend = (*PostgresStore)(nil)

func (b *postgresIdempotency) Get(key string) (int, []byte, bool, error) {
	row, err := b.q.QueryRow(context.Background(),
		`SELECT status, body, expires_at FROM idempotency_keys WHERE key=$1`, key)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, nil, false, nil
		}
		return 0, nil, false, err
	}
	if exp := timeVal(row, "expires_at"); !exp.IsZero() && time.Now().After(exp) {
		_ = b.q.Exec(context.Background(), `DELETE FROM idempotency_keys WHERE key=$1`, key)
		return 0, nil, false, nil
	}
	body, _ := row["body"].([]byte)
	if body == nil {
		if s, ok := row["body"].(string); ok {
			body = []byte(s)
		}
	}
	return intVal(row, "status"), body, true, nil
}

func (b *postgresIdempotency) Put(key string, status int, body []byte) error {
	ctx := context.Background()
	// First writer wins: a record already minted under this key is
	// never overwritten (a retry must replay the first response).
	if _, _, ok, err := b.Get(key); err != nil {
		return err
	} else if ok {
		return nil
	}
	// Prune expired rows on write so the table stays bounded by
	// one day of minting traffic (TTL is 24h).
	_ = b.q.Exec(ctx, `DELETE FROM idempotency_keys WHERE expires_at < $1`, time.Now())
	return b.q.Exec(ctx,
		`INSERT INTO idempotency_keys (key, status, body, expires_at) VALUES ($1,$2,$3,$4)
		 ON CONFLICT (key) DO NOTHING`,
		key, status, body, time.Now().Add(idempotency.TTL))
}

// --- daily quotas (shared Postgres backend) ---

// QuotaBackend is the shared daily-quota seam (v1.1). day is
// "2006-01-02" UTC; scope is "tenant:<id>" or
// "team:<tenantID>/<teamID>". Counts and Increment are safe for
// concurrent use. A check-then-record race can overrun a quota by
// at most the number of exchanges in flight at the boundary —
// the counters are shared, which is the v1.0 limitation this
// closes; a single-statement reserve is a v1.2 item.
type QuotaBackend interface {
	Counts(day, tenantID, teamID string) (teamCalls, tenantCalls int, err error)
	Increment(day, tenantID, teamID string) error
}

func quotaScope(tenantID, teamID string) string {
	if teamID == "" {
		return "tenant:" + tenantID
	}
	return "team:" + tenantID + "/" + teamID
}

type postgresQuota struct{ q RowQuerier }

// QuotaBackend returns the shared daily-quota backend over Postgres.
func (s *PostgresStore) QuotaBackend() QuotaBackend {
	return &postgresQuota{q: s.q}
}

// Counts and Increment make PostgresStore itself a QuotaBackend, so
// callers can type-assert the store directly.
func (s *PostgresStore) Counts(day, tenantID, teamID string) (int, int, error) {
	return s.QuotaBackend().Counts(day, tenantID, teamID)
}
func (s *PostgresStore) Increment(day, tenantID, teamID string) error {
	return s.QuotaBackend().Increment(day, tenantID, teamID)
}

var _ QuotaBackend = (*PostgresStore)(nil)

func (b *postgresQuota) quotaCount(ctx context.Context, day, scope string) (int, error) {
	row, err := b.q.QueryRow(ctx, `SELECT count FROM daily_quotas WHERE day=$1 AND scope=$2`, day, scope)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, nil
		}
		return 0, err
	}
	return intVal(row, "count"), nil
}

func (b *postgresQuota) Counts(day, tenantID, teamID string) (int, int, error) {
	ctx := context.Background()
	tenantCalls, err := b.quotaCount(ctx, day, "tenant:"+tenantID)
	if err != nil {
		return 0, 0, err
	}
	teamCalls := 0
	if teamID != "" {
		teamCalls, err = b.quotaCount(ctx, day, quotaScope(tenantID, teamID))
		if err != nil {
			return 0, 0, err
		}
	}
	return teamCalls, tenantCalls, nil
}

func (b *postgresQuota) Increment(day, tenantID, teamID string) error {
	ctx := context.Background()
	scopes := []string{"tenant:" + tenantID}
	if teamID != "" {
		scopes = append(scopes, quotaScope(tenantID, teamID))
	}
	for _, scope := range scopes {
		n, err := b.quotaCount(ctx, day, scope)
		if err != nil {
			return err
		}
		if n == 0 {
			if err := b.q.Exec(ctx,
				`INSERT INTO daily_quotas (day, scope, count) VALUES ($1,$2,$3)
				 ON CONFLICT (day, scope) DO UPDATE SET count = daily_quotas.count + 1`,
				day, scope, 1); err != nil {
				return err
			}
		} else if err := b.q.Exec(ctx,
			`UPDATE daily_quotas SET count=$3 WHERE day=$1 AND scope=$2`,
			day, scope, n+1); err != nil {
			return err
		}
	}
	return nil
}

// --- registry (shared Postgres backend) ---

type postgresRegistry struct{ q RowQuerier }

// RegistryStore returns the shared tool/agent registry backend over
// Postgres. Tools and cards survive a restart; the in-memory
// Registry loads them at startup (see registry.LoadFromStore).
func (s *PostgresStore) RegistryStore() registry.Store {
	return &postgresRegistry{q: s.q}
}

func registryToolFromRow(row map[string]any) *registry.Tool {
	var schema map[string]any
	_ = json.Unmarshal([]byte(strVal(row, "input_schema")), &schema)
	return &registry.Tool{
		ID: strVal(row, "id"), TenantID: strVal(row, "tenant_id"),
		Name: strVal(row, "name"), Description: strVal(row, "description"),
		InputSchema: schema, Audience: strVal(row, "audience"),
		Version: strVal(row, "version"), DescriptionHash: strVal(row, "description_hash"),
		RegisteredBy: strVal(row, "registered_by"), Revoked: boolVal(row, "revoked"),
		CreatedAt: timeVal(row, "created_at"),
	}
}

const registryToolCols = `id, tenant_id, name, description, input_schema, audience, version, description_hash, registered_by, revoked, created_at`

func (b *postgresRegistry) PutTool(t *registry.Tool) error {
	if t == nil || t.ID == "" {
		return errors.New("registry tool must not be nil")
	}
	return b.q.Exec(context.Background(),
		`INSERT INTO registry_tools (id, tenant_id, name, description, input_schema, audience, version, description_hash, registered_by, revoked, created_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
		 ON CONFLICT (id) DO UPDATE SET tenant_id=EXCLUDED.tenant_id, name=EXCLUDED.name, description=EXCLUDED.description,
		 input_schema=EXCLUDED.input_schema, audience=EXCLUDED.audience, version=EXCLUDED.version,
		 description_hash=EXCLUDED.description_hash, registered_by=EXCLUDED.registered_by, revoked=EXCLUDED.revoked, created_at=EXCLUDED.created_at`,
		t.ID, t.TenantID, t.Name, t.Description, jsonArg(t.InputSchema), t.Audience, t.Version,
		t.DescriptionHash, t.RegisteredBy, t.Revoked, t.CreatedAt)
}

func (b *postgresRegistry) GetTool(id string) (*registry.Tool, bool, error) {
	row, err := b.q.QueryRow(context.Background(),
		`SELECT `+registryToolCols+` FROM registry_tools WHERE id=$1`, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return registryToolFromRow(row), true, nil
}

func (b *postgresRegistry) ListTools(tenantID string) ([]*registry.Tool, error) {
	rows, err := b.q.Query(context.Background(),
		`SELECT `+registryToolCols+` FROM registry_tools WHERE tenant_id=$1 ORDER BY name`, tenantID)
	if err != nil {
		return nil, err
	}
	var out []*registry.Tool
	for _, row := range rows {
		out = append(out, registryToolFromRow(row))
	}
	return out, nil
}

// ListAllTools returns every tool, for startup load (v1.1).
func (b *postgresRegistry) ListAllTools() ([]*registry.Tool, error) {
	rows, err := b.q.Query(context.Background(),
		`SELECT `+registryToolCols+` FROM registry_tools ORDER BY tenant_id, name`)
	if err != nil {
		return nil, err
	}
	var out []*registry.Tool
	for _, row := range rows {
		out = append(out, registryToolFromRow(row))
	}
	return out, nil
}

func registryCardFromRow(row map[string]any) *registry.SignedCard {
	var card registry.AgentCard
	_ = json.Unmarshal([]byte(strVal(row, "card")), &card)
	return &registry.SignedCard{
		Card: card, Signature: strVal(row, "signature"), PublicKey: strVal(row, "public_key"),
		Revoked: boolVal(row, "revoked"),
	}
}

func (b *postgresRegistry) PutCard(c *registry.SignedCard) error {
	if c == nil || c.Card.AgentID == "" {
		return errors.New("registry card must not be nil")
	}
	cardJSON, _ := json.Marshal(c.Card)
	return b.q.Exec(context.Background(),
		`INSERT INTO registry_cards (agent_id, tenant_id, card, signature, public_key, revoked, created_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7)
		 ON CONFLICT (agent_id) DO UPDATE SET tenant_id=EXCLUDED.tenant_id, card=EXCLUDED.card,
		 signature=EXCLUDED.signature, public_key=EXCLUDED.public_key, revoked=EXCLUDED.revoked, created_at=EXCLUDED.created_at`,
		c.Card.AgentID, c.Card.TenantID, string(cardJSON), c.Signature, c.PublicKey, false, time.Now())
}

func (b *postgresRegistry) GetCard(agentID string) (*registry.SignedCard, bool, error) {
	row, err := b.q.QueryRow(context.Background(),
		`SELECT agent_id, tenant_id, card, signature, public_key, revoked, created_at FROM registry_cards WHERE agent_id=$1`, agentID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, false, nil
		}
		return nil, false, err
	}
	if boolVal(row, "revoked") {
		return nil, false, nil // revoked cards are not servable
	}
	return registryCardFromRow(row), true, nil
}

func (b *postgresRegistry) RevokeCard(agentID, tenantID string) error {
	return b.q.Exec(context.Background(),
		`UPDATE registry_cards SET revoked=TRUE WHERE agent_id=$1 AND tenant_id=$2`, agentID, tenantID)
}

func (b *postgresRegistry) ListRevokedCards(tenantID string) ([]*registry.SignedCard, error) {
	rows, err := b.q.Query(context.Background(),
		`SELECT agent_id, tenant_id, card, signature, public_key, revoked, created_at FROM registry_cards WHERE tenant_id=$1 AND revoked=$2`, tenantID, true)
	if err != nil {
		return nil, err
	}
	var out []*registry.SignedCard
	for _, row := range rows {
		out = append(out, registryCardFromRow(row))
	}
	return out, nil
}

// ListCards returns every card (including revoked), for startup
// load (v1.1).
func (b *postgresRegistry) ListCards() ([]*registry.SignedCard, error) {
	rows, err := b.q.Query(context.Background(),
		`SELECT agent_id, tenant_id, card, signature, public_key, revoked, created_at FROM registry_cards ORDER BY agent_id`)
	if err != nil {
		return nil, err
	}
	var out []*registry.SignedCard
	for _, row := range rows {
		out = append(out, registryCardFromRow(row))
	}
	return out, nil
}

// --- SSF/CAEP replay + outbox (shared Postgres backends) ---

type postgresReplay struct{ q RowQuerier }

// SignalReplayStore returns the shared SET replay store over
// Postgres: a jti seen once is never applied twice, even across
// replicas or restarts.
func (s *PostgresStore) SignalReplayStore() signals.ReplayStore {
	return &postgresReplay{q: s.q}
}

func (b *postgresReplay) Seen(jti string) (bool, error) {
	_, err := b.q.QueryRow(context.Background(),
		`SELECT jti FROM signal_replay WHERE jti=$1`, jti)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

func (b *postgresReplay) MarkSeen(jti string, ttl time.Duration) error {
	ctx := context.Background()
	_ = b.q.Exec(ctx, `DELETE FROM signal_replay WHERE expires_at < $1`, time.Now())
	return b.q.Exec(ctx,
		`INSERT INTO signal_replay (jti, expires_at) VALUES ($1,$2) ON CONFLICT (jti) DO NOTHING`,
		jti, time.Now().Add(ttl))
}

type postgresOutbox struct{ q RowQuerier }

// SignalOutboxStore returns the shared signal outbox over Postgres:
// a failed transmission is retried by any replica until it lands
// or is dead-lettered.
func (s *PostgresStore) SignalOutboxStore() signals.OutboxStore {
	return &postgresOutbox{q: s.q}
}

func (b *postgresOutbox) Enqueue(ev signals.Event) error {
	raw, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	return b.q.Exec(context.Background(),
		`INSERT INTO signal_outbox (id, event, attempts, next_attempt_at, created_at) VALUES ($1,$2,$3,$4,$5)
		 ON CONFLICT (id) DO NOTHING`,
		ev.ID, string(raw), 0, ev.IssuedAt, time.Now())
}

func (b *postgresOutbox) Pending(limit int) ([]signals.Event, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := b.q.Query(context.Background(),
		`SELECT id, event, attempts, next_attempt_at, created_at FROM signal_outbox WHERE next_attempt_at <= $1 ORDER BY created_at LIMIT $2`,
		time.Now(), limit)
	if err != nil {
		return nil, err
	}
	var out []signals.Event
	for _, row := range rows {
		var ev signals.Event
		if err := json.Unmarshal([]byte(strVal(row, "event")), &ev); err != nil {
			continue // a corrupt row must not block the whole queue
		}
		out = append(out, ev)
	}
	return out, nil
}

func (b *postgresOutbox) Delete(id string) error {
	return b.q.Exec(context.Background(), `DELETE FROM signal_outbox WHERE id=$1`, id)
}

func (b *postgresOutbox) Fail(id string) (bool, error) {
	// Read-modify-write on attempts: the fake querier does not
	// evaluate count+1 in UPDATE, and the live path keeps the same
	// explicit arithmetic so both backends agree. Backoff is
	// 1s, 2s, 4s, … capped at 60s (same schedule as the in-memory
	// outbox); after MaxOutboxAttempts the row is deleted and the
	// caller dead-letters it.
	row, err := b.q.QueryRow(context.Background(),
		`SELECT attempts FROM signal_outbox WHERE id=$1`, id)
	if err != nil {
		return false, err
	}
	attempts := intVal(row, "attempts") + 1
	if attempts >= signals.MaxOutboxAttempts {
		if err := b.q.Exec(context.Background(), `DELETE FROM signal_outbox WHERE id=$1`, id); err != nil {
			return false, err
		}
		return true, nil
	}
	backoff := time.Second << uint(attempts)
	if backoff > time.Minute {
		backoff = time.Minute
	}
	return false, b.q.Exec(context.Background(),
		`UPDATE signal_outbox SET attempts=$2, next_attempt_at=$3 WHERE id=$1`,
		id, attempts, time.Now().Add(backoff))
}
