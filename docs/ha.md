# HA / multi-replica (v1.0)

## What "HA" means here

The platform is stateless except for three in-process structures.
Everything durable lives in Postgres. That is the whole HA story:

| State | Where it lives | Multi-replica behaviour |
|---|---|---|
| Tenants, teams, grants, policies, sessions, audit | Postgres | Shared, durable. Safe. |
| Audit chain appends | Postgres, per-tenant advisory lock | Serialised per tenant (see below). |
| Per-team DEKs (wrapped) | Postgres `dek_keys` (v1.4) | Shared, durable. Any replica decrypts a token sealed by another; wrong-master replica fails closed. Without Postgres (local mode) DEKs are in-memory only. |
| Idempotency store (exchange/mint replay) | In-process memory, 24h TTL | **Per replica.** A retry that lands on another replica mints again. A shared store is a v1.1 item. |
| Daily quota counters (broker) | In-process memory, reset UTC midnight | **Per replica.** Effective ceiling is replicas × cap. A shared counter is a v1.1 item. |
| OTEL spans/metrics | OTEL exporter | Per replica, as usual. |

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

- **No live multi-replica test exists.** The advisory-lock test
  proves serialisation against one Postgres from two clients in
  this VM; a real two-replica Kubernetes deployment has not been
  run here (no cluster in this VM). The first real HA deploy is the
  live test — run it with `replicaCount: 2`, kill one pod, and watch
  `/healthz` and the audit chain verify endpoint.
  - What *is* live-tested across two replicas (v1.4, without
    Kubernetes): two separate vault instances sharing one Postgres
    DEK store — replica A seals, replica B decrypts and exchanges
    (`TestSharedDEKLiveTwoReplicas`, `TestTwoReplicaExchangeSharedDEK`),
    and a live two-binary smoke test (replica A seeds the demo
    connection, replica B exchanges the demo grant; a wrong-master
    replica is refused). The remaining untested part is the
    Kubernetes deployment itself (pod scheduling, service routing,
    rolling update under load), not the cross-replica data path.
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
