# HA / multi-replica (v1.1)

## What "HA" means here

The platform is stateless except for OTEL spans/metrics (per
replica, as usual). Everything durable lives in Postgres. That is
the whole HA story:

| State | Where it lives | Multi-replica behaviour |
|---|---|---|
| Tenants, teams, grants, policies, sessions, audit | Postgres | Shared, durable. Safe. |
| Audit chain appends | Postgres, per-tenant advisory lock, chain head read inside the tx | Serialised per tenant (see below). |
| Idempotency store (exchange/mint replay) | Postgres (`idempotency_keys`), 24h TTL; in-memory only in local mode | **Shared.** A retry that lands on another replica replays byte-identically instead of minting again. |
| Daily quota counters (broker) | Postgres (`daily_quotas`), reset UTC midnight; in-memory only in local mode | **Shared.** Ceilings are exact, not replicas × cap. |
| Tool registry + Agent Cards | Postgres (`registry_tools`, `registry_cards`); in-memory only in local mode | **Shared.** Tools and cards survive a restart; card revocations are durable. |
| SSF replay store + signal outbox | Postgres (`signal_replay`, `signal_outbox`); in-memory only in local mode | **Shared.** A `jti` seen by one replica is deduped by all; a down receiver is retried from the outbox by any replica. |

## Audit chain: advisory lock

`PostgresStore.AuditAppendErr` opens a transaction, takes
`pg_advisory_xact_lock(hashtext(tenant_id))`, and **reads the
chain head and the retention anchor inside that transaction**
(v1.1 — the head read used to go through the pool, so the lock
serialised appends but the read was not part of the tx) before
inserting the audit row, then commits. The lock is
transaction-scoped, so it is released at COMMIT and never blocks
other tenants. Two replicas can never interleave one tenant's hash
chain; a lock failure aborts before the INSERT, so a failed append
never leaves a half-written chain link.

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
- `helm template` was not run in this VM (no `helm` binary); the
  templates were validated with Go's `text/template` parser and the
  values/Chart YAML parse in CI. Run `helm template` / `helm lint`
  before first install.
- The in-memory backends remain the local-mode behaviour: with no
  `DATABASE_URL` the idempotency store, quota counters, registry
  and SSF replay/outbox are per-process, as before. That is the
  single-binary laptop mode, not a server deployment — run server
  mode against Postgres for shared state.

## Replica-loss test (in-process)

The broker quota counters and idempotency store are exercised under
`-race` with concurrent goroutines (`TestConcurrentAccess` in
`internal/idempotency`, quota tests in `internal/broker`). There is
no chaos test that kills a replica mid-flight — that needs a real
cluster (see above).
