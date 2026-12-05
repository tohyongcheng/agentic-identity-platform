# HA / multi-replica (v1.0, shared state in v1.3)

## What "HA" means here

The platform is stateless except for three in-process structures.
Everything durable lives in Postgres. That is the whole HA story:

| State | Where it lives | Multi-replica behaviour |
|---|---|---|
| Tenants, teams, grants, policies, sessions, audit | Postgres | Shared, durable. Safe. |
| Audit chain appends | Postgres, per-tenant advisory lock | Serialised per tenant (see below). |
| Rate-limit buckets | Postgres (`rate_limit_buckets`) or Redis, v1.3 | **Shared.** One ceiling across replicas (see below). In-process only in local mode. |
| Revocation records | Postgres (`revocations`), v1.3 | **Shared.** A revoke on one replica denies on every other (see below). |
| Idempotency store (exchange/mint replay) | In-process memory, 24h TTL | **Per replica.** A retry that lands on another replica mints again. A shared store is a v1.1 item. |
| Daily quota counters (broker) | In-process memory, reset UTC midnight | **Per replica.** Effective ceiling is replicas × cap. A shared counter is a v1.1 item. |
| OTEL spans/metrics | OTEL exporter | Per replica, as usual. |

## Shared rate limiter and revocation cache (v1.3)

- **Rate limiter.** `AIP_RATE_LIMIT_STORE=postgres` (default
  when `DATABASE_URL` is set) or `redis`
  (`AIP_REDIS_ADDR`). Buckets live in `rate_limit_buckets`
  (row-locked `SELECT ... FOR UPDATE` per allow) or in Redis
  (one atomic Lua script per allow). A hijacked agent's 60/min
  is 60/min total, not 60/min per replica. Both backends fail
  closed on error. Local mode keeps the in-memory limiter.
  See `docs/rate-limiting.md`.
- **Revocation cache.** With Postgres, the SSF hub consumer is
  a `SharedRevocationCache` over the `revocations` table:
  `Broker.Revoke` records there and `Exchange` consults it for
  grant / session / agent / user. A revoke on replica A denies
  on replica B even if B missed the SSF signal or its store
  still shows the subject live. See `docs/revocation.md`.

## Multi-replica behaviour test (v1.3)

`internal/multireplica` runs two fully-wired brokers against
one Postgres (no Kubernetes — no cluster in this VM) and proves
the shared behaviour end to end: burst 3 allows exactly 3
exchanges in total across two replicas; a grant revoked on A is
denied on B; a cross-host chain (one hop attested by a peer
server over HTTP) exchanges on A, and is denied with a wrong
peer token or no remote attestor. Live Postgres + live Redis 7
are required (`DATABASE_URL`, `AIP_REDIS_ADDR`); the tests skip
honestly without them.

## Audit chain: advisory lock

`PostgresStore.AuditAppendErr` opens a transaction and takes
`pg_advisory_xact_lock(hashtext(tenant_id))` before inserting the
audit row, then commits. The lock is transaction-scoped, so it is
released at COMMIT and never blocks other tenants. Two replicas can
never interleave one tenant's hash chain; a lock failure aborts
before the INSERT, so a failed append never leaves a half-written
chain link.

Verified: `TestAuditAdvisoryLock` (fake querier, statement order),
`TestAuditAdvisoryLockLive` (real Postgres 16: two separate stores,
20 concurrent appends, all 20 landed exactly once), and the live
`TestPostgresLiveConformance` run. When the querier does not support
transactions (only the test fake without `BeginTx` would), the append
falls back to a plain INSERT — the production `sqlAdapter` always
supports transactions.

## Replica loss: fail closed, not fail open

- A replica that loses Postgres cannot serve: every store call
  errors, and the API returns 5xx instead of minting from stale
  state. There is no in-memory fallback for the Postgres store.
- A replica that loses its OTEL endpoint keeps serving (OTEL is
  best-effort, no-op when disabled).
- A replica that loses the OPA/PDP endpoint fails closed: the OPA
  client denies on error (see `docs/pdp.md`).
- The Helm chart runs 2 replicas with `maxUnavailable: 0`,
  `maxSurge: 1`, a PodDisruptionBudget (`minAvailable: 1`), preferred
  pod anti-affinity across hosts, and liveness/readiness probes on
  `/healthz`. A voluntary disruption (node drain, upgrade) takes one
  pod at a time and never leaves zero replicas serving.

## What is NOT yet HA-tested

- **No live multi-replica Kubernetes test exists.** The
  advisory-lock test and the v1.3 multi-replica tests prove
  serialisation and shared state against one Postgres from two
  clients in this VM; a real two-replica Kubernetes deployment
  has not been run here (no cluster in this VM). The first real
  HA deploy is the live test — run it with `replicaCount: 2`,
  kill one pod, and watch `/healthz` and the audit chain verify
  endpoint.
- `helm template` was not run in this VM (no `helm` binary); the
  templates were validated with Go's `text/template` parser and the
  values/Chart YAML parse in CI. Run `helm template` / `helm lint`
  before first install.
- The in-memory idempotency store and quota counters are the known
  per-replica gaps (table above). If you run >1 replica before v1.1,
  accept the documented ceilings, or run a single replica and accept
  the availability trade-off.

## Replica-loss test (in-process)

The broker quota counters and idempotency store are exercised under
`-race` with concurrent goroutines (`TestConcurrentAccess` in
`internal/idempotency`, quota tests in `internal/broker`). There is
no chaos test that kills a replica mid-flight — that needs a real
cluster (see above).
