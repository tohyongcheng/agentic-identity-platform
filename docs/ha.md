# HA / multi-replica (v1.5)

## What "HA" means here

The platform is stateless except for structures that now live in
Postgres whenever `DATABASE_URL` is set. That is the whole HA
story:

| State | Where it lives | Multi-replica behaviour |
|---|---|---|
| Tenants, teams, grants, policies, sessions, audit | Postgres | Shared, durable. Safe. |
| Audit chain appends | Postgres, per-tenant advisory lock, chain head read inside the tx | Serialised per tenant (see below). |
| Idempotency store (exchange/mint replay) | Postgres (`idempotency_keys`, v1.1/v1.2), 24h TTL, 10,000-row cap; in-memory only in local mode | **Shared.** A retry that lands on another replica replays byte-identically instead of minting again. |
| Daily quota counters (broker) | Postgres (`quota_counts`, atomic reserve, v1.2), reset UTC midnight; in-memory only in local mode | **Shared.** Ceilings are exact, not replicas × cap. |
| Tool registry + Agent Cards | Postgres (`registry_tools`, `registry_cards`); in-memory only in local mode | **Shared.** Tools and cards survive a restart; card revocations are durable. |
| SSF replay store + signal outbox | Postgres (`signal_replay`, `signal_outbox`); in-memory only in local mode | **Shared.** A `jti` seen by one replica is deduped by all; a down receiver is retried from the outbox by any replica. |
| Rate-limit buckets | Postgres (`rate_limit_buckets`) or Redis, v1.3 | **Shared.** One ceiling across replicas (see below). In-process only in local mode. |
| Revocation records | Postgres (`revocations`), v1.3 | **Shared.** A revoke on one replica denies on every other (see below). |
| Per-team DEKs (wrapped) | Postgres `dek_keys` (v1.4) | Shared, durable. Any replica decrypts a token sealed by another; wrong-master replica fails closed. Without Postgres (local mode) DEKs are in-memory only. |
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

## Quota reserve: short transaction, lock-first (v1.2)

The daily quota is reserved in the store immediately before the
broker mints, so the ceiling is exact across replicas. The
implementation is a **short transaction, lock-first**:

1. `BeginTx`
2. `pg_advisory_xact_lock(hashtext(tenant_id))` — serialises all
   reserves for this tenant, across replicas
3. read both counters (team + tenant) inside the transaction
4. conditionally upsert both, or roll back when a cap refuses
5. commit

A **single-statement CTE reserve cannot atomically gate two
counters** — that was the first implementation, and live tests
caught it: the `ON CONFLICT DO UPDATE ... WHERE` re-check only
sees its own row, so under 40-way racing with teamCap=100 /
tenantCap=10 the team counter over-counted to 12–13 while the
tenant counter stayed at 10 (3 of 5 runs failed, even after adding
a tenant-cap subquery to the team leg's WHERE). The
single-statement form (`quotaReserveSQL`) is kept only as a
fallback for queriers without transactions; the transaction form
is authoritative whenever `BeginTx` is available.

Verified live: `TestQuotaReservePostgresLiveConcurrency` (40
racers, cap 10 → exactly 10 succeed, counts exactly 10) and
`TestQuotaReservePostgresLiveNoPartialIncrement` (teamCap 100 /
tenantCap 10 → team == tenant == 10), both passing 5/5 fresh-DB
runs against Postgres 16. A leaked-transaction bug (rollback
missing on the cap-refused path) was caught in review and fixed.

Without Postgres the broker falls back to the in-memory store's
`QuotaReserve`, which is exact within one process but per
replica — the effective ceiling is replicas × cap, and a restart
resets the day's counts (fail-open on quota only — every other
decision still fails closed). Quota counters reset at UTC
midnight; denied and stepped-up calls never consume quota.

## Idempotency store: Postgres when configured (v1.2)

When `DATABASE_URL` is set, `cmd/server` wires
`idempotency.NewPostgresStore(pg.Querier())` — the
`idempotency_keys` table, capped at 10,000 rows (expired rows and
the oldest rows past the cap are pruned on Put; rows expire after
the 24h TTL). A client retry after a network drop replays on any
replica instead of minting a second live credential. Without
Postgres the in-memory store is used, with the same cap and TTL
but per-replica replay only.

Verified live: `TestPostgresStoreLiveCrossReplica` (Put on
replica 1, Get on replica 2), `TestPostgresStoreLiveCap`,
`TestPostgresStoreLiveExpiry`; a fake-querier unit test covers
the cap without a database.

## Helm chart: linted and rendered in CI (v1.2)

`helm lint` and `helm template` (defaults, ingress-enabled, and
in-process-TLS renders) run in CI (`.github/workflows/ci.yml`,
`azure/setup-helm@v4`, Helm 3.18.0) and in `scripts/verify.sh`
(skipped, not failed, when helm is not installed). The TLS render
check greps for the mounted `tls.crt`/`tls.key` from the named
Secret — a real check, not a parse-only one. Before v1.2 the
templates were validated only with Go's `text/template` parser.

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

## Replica-kill live test (v1.5)

`internal/multireplica.TestReplicaKillTwoBinaries` is the closest
live proof of the Helm deployment this VM can run: two REAL server
binaries share one Postgres (fresh `aip_test_v15`), exactly as two
Helm replicas would. It proves, over HTTP with the demo grant:
exchange works on replica A; A is SIGKILLed; exchange still works
on replica B; `/v1/audit/verify?tenant_id=tnt_demo` still reports
`verified:true` on B; a grant revoked on B is denied by A after A
restarts. Needs `DATABASE_URL` (live Postgres) and the Go toolchain
to build the binary; skips honestly without them.

## Kubernetes: what is blocked, what exists instead (v1.5)

**A live Kubernetes test cannot run in this VM.** No container
can start here — verified 2026-12-06:
`docker run --rm hello-world` (and `--privileged`,
`--security-opt seccomp=unconfined`) all fail at OCI runtime
create with `runc create failed: unable to start container
process: error spawning mount remapping thread: mount source
thread: join container mntns: setns: operation not permitted`.
kind creates its nodes as Docker containers and k3s runs the same
OCI runtime, so both hit the same wall. This is a property of the
VM, not of the chart: user namespaces work (`unshare -rm` succeeds)
and the Docker daemon itself is up.

What exists instead, all verified in this VM:
- The replica-kill test above (two real binaries, one Postgres).
- `helm lint` + `helm template` pass (Helm 3.18.6): defaults,
  ingress, and in-process TLS render; the Deployment renders
  `replicas: 2`, PDB, probes, and anti-affinity.
- `scripts/k8s/install-kind.sh`: installs kind/kubectl/helm,
  builds and loads the server image, installs Postgres and the
  chart with 2 replicas, waits for both ready, and prints the
  four live checks (healthz 1.5.0, exchange across a pod kill,
  audit verify, revoke-then-restart). Run it on a machine with
  working Docker; it refuses to proceed if `docker run
  hello-world` fails.
- **Chart fix found while writing the script (v1.5):** the chart
  never wired `DATABASE_URL` — `postgres.enabled: true` in
  values.yaml was dangling, and the Deployment had no Postgres
  env at all, so two Helm replicas would each have run the
  in-memory/file store and the shared-state guarantees would not
  have held. The chart now has `database.url` (dev/kind only) and
  `database.existingSecret` (production: a Secret holding a
  `DATABASE_URL` key); the Deployment renders `DATABASE_URL`
  from one of them, and the stale comment claiming per-replica
  idempotency/quota counters is corrected.

## What is NOT yet HA-tested

- **No live multi-replica Kubernetes test exists.** The advisory-lock test,
  the quota-reserve test, the idempotency cross-replica test, the
  v1.3 multi-replica tests, and the v1.5 replica-kill test prove
  serialisation and shared state against one Postgres from two
  clients/binaries in this VM; a real two-replica Kubernetes
  deployment has not been run here (no container can start in
  this VM — see above). The first real HA deploy is the live
  test: run `scripts/k8s/install-kind.sh`, kill one pod, and watch
  `/healthz` and the audit chain verify endpoint.
- The in-memory backends remain the local-mode behaviour: with no
  `DATABASE_URL` the idempotency store, quota counters, registry,
  SSF replay/outbox, rate limiter and revocation cache are
  per-process, as before. That is the single-binary laptop mode,
  not a server deployment — run server mode against Postgres for
  shared state.
- What *is* live-tested across two replicas (v1.4, without
  Kubernetes): two separate vault instances sharing one Postgres
  DEK store — replica A seals, replica B decrypts and exchanges
  (`TestSharedDEKLiveTwoReplicas`, `TestTwoReplicaExchangeSharedDEK`),
  and a live two-binary smoke test (replica A seeds the demo
  connection, replica B exchanges the demo grant; a wrong-master
  replica is refused). The remaining untested part is the
  Kubernetes deployment itself (pod scheduling, service routing,
  rolling update under load), not the cross-replica data path.

## Replica-loss test (in-process)

The broker quota reserve and idempotency store are exercised under
`-race` with concurrent goroutines (quota race test in
`internal/broker`, `TestConcurrentAccess` in
`internal/idempotency`). There is no chaos test that kills a
replica mid-flight — that needs a real cluster (see above).
