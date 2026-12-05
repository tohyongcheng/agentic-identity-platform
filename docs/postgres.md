# Postgres store — v0.2

## Choosing a backend

| Mode | Store | Selected by |
|---|---|---|
| Local / laptop (default) | In-memory DB + JSON file (`state.json`, 0600) | No `DATABASE_URL` |
| Server / BYOC | Postgres | `DATABASE_URL=postgres://user:pass@host:5432/aip` |

Both implement the same `store.Store` interface, so the API,
broker and auth code do not change between modes. Writes through
the interface are durable immediately in Postgres (each Put is an
upsert); the file DB flushes on `Save()` (every 30s in the server).

## Schema

`internal/store/postgres.go` — `MigrationDDL` (idempotent,
`CREATE TABLE IF NOT EXISTS`): `tenants`, `teams`, `users`,
`agents`, `grants`, `connections`, `policies`, `audit` (with a
`seq BIGSERIAL` for stable newest-first ordering), `sessions`,
`leases`. Tenant indexes on every table. Lease **values are never
persisted** (only lease metadata), matching the in-memory store.

## How it is tested — and what is NOT live-tested

- **Fake querier** (`internal/store/postgres_fake.go`): an
  in-memory `RowQuerier` that records every statement and answers
  from canned rows. The test suite verifies statement text,
  argument binding (tenant as `$1`, never string-interpolated),
  tenant scoping, upsert behaviour (`ON CONFLICT`), row mapping
  (including JSON list columns), and error propagation.
- **Conformance** (`postgres_test.go`): the same Store contract
  runs against both the in-memory DB and the Postgres store over
  the fake — put/get/list, cross-tenant isolation, audit
  newest-first + limit, lease value never readable back.
- **Live conformance** (`TestPostgresLiveConformance`): runs the
  same contract against a real Postgres when `DATABASE_URL` is
  set. **It is SKIPPED in this VM — no Postgres, psql or Docker
  was available — and is not claimed as run.** Run it before
  relying on Postgres in production:
  ```sh
  docker compose up postgres   # or any Postgres 16
  DATABASE_URL=postgres://aip:aip-password@localhost:5432/aip \
    go test ./internal/store/ -run TestPostgresLiveConformance -v
  ```
- **Driver**: `github.com/jackc/pgx/v5/stdlib` (BSD, free) via
  `database/sql`. No paid tier. `go.mod` stays on Go 1.24.

## Migrating from the file store

1. Start Postgres (compose includes a `postgres:16-alpine` service).
2. Set `DATABASE_URL` and start the server — it runs migrations on
   startup and seeds the demo tenant only if the store is empty.
3. To carry existing file-store data over, export it first
   (`state.json` is the same JSON shape as the store) and import
   via the API, or write a one-off migration script — there is no
   automatic file→Postgres migration in v0.2.

## Production checklist

- Use a dedicated Postgres user with least privilege, TLS, and
  backups / point-in-time recovery; the platform never needs
  superuser after migration.
- `DATABASE_URL` must come from a secret manager / env, never
  committed. Rotate the password via your secret provider.
- Monitor: connection pool, slow queries (audit inserts are the
  hot path), and table growth (audit is append-only — archive it).
