# Changelog

All notable changes to the Agentic Identity Platform, in
Keep-a-Changelog style. Dates are in Asia/Singapore.

## [Unreleased]

### Changed
- Observability backend replaced: Jaeger is gone; the local backend
  is now ClickStack (ClickHouse + OTel Collector + HyperDX UI,
  `clickhouse/clickstack-all-in-one:2.42.0`), wired in
  `docker-compose.yml` (UI on 8081, OTLP 4317/4318, ClickHouse
  8123). Ingestion needs a team API key, sent as the
  `authorization` OTLP header — see `docs/observability.md`.

### Added
- `AIP_OTEL_HEADERS` alias for `OTEL_EXPORTER_OTLP_HEADERS`
  (standard var wins on conflict); `TestOTLPHeadersSent` proves
  the header reaches the collector via a local OTLP/HTTP stub.

## [1.5.0] — 2026-12-06

### Added
- Full Cedar engine option (`AIP_PDP=cedar-full`): real Cedar
  language policies via cedar-policy/cedar-go v1.8.0 (Apache-2.0),
  with permit/forbid, `when` conditions on entity attributes and
  context, and forbid-wins. Stored-policy applicability, quotas,
  and denied-tools still apply first; a Cedar Allow for a
  high-impact tool still steps up. Example document in
  `examples/cedar/policies.cedar`. See `docs/pdp.md`.
- Replica-kill live test (`TestReplicaKillTwoBinaries`): two real
  server binaries against one Postgres — SIGKILL one replica, the
  survivor keeps serving, the audit chain verifies, and a
  revocation on the survivor is honoured after restart.
- Helm chart now wires `DATABASE_URL` (`database.url` for
  dev/kind, `database.existingSecret` for production).
- `scripts/k8s/install-kind.sh`: kind cluster + Postgres + chart
  with 2 replicas, with the four live checks.

### Fixed
- Helm chart never set `DATABASE_URL` (dangling
  `postgres.enabled: true` in values); two replicas would each
  have run the in-memory/file store. Removed the dangling value,
  added `database.url` / `database.existingSecret`, and corrected
  the stale Deployment comment claiming per-replica idempotency
  and quota counters.

### Known limitations
- Live Kubernetes test still blocked in this VM: no container can
  start (runc `setns: operation not permitted`, even
  `--privileged`); kind/k3s hit the same wall. The kind script is
  runnable on a machine with working Docker. See `docs/ha.md`.

## [1.1.0] — 2026-12-05

### Added
- Shared idempotency store + shared daily quota counters in
  Postgres (`idempotency_keys`, `daily_quotas`): multi-replica
  ceilings are exact, not replicas × cap; a retry on another
  replica replays byte-identically. In-memory backends remain for
  local mode. See `docs/ha.md`, `docs/api.md`.
- Registry Postgres persistence (`registry_tools`,
  `registry_cards`): tools and Agent Cards survive a restart in
  server mode (cards need a fixed `AIP_CARD_SIGNING_KEY` to
  verify after restart — an ephemeral key refuses them, as
  before); card revocation list via
  `POST /v1/agents/{id}/card/revoke` (durable; re-issuing clears
  it). See `docs/tool-registry.md`.
- SSF/CAEP retry/backoff outbox (`signal_outbox`, 10s retry loop,
  1s doubling to 60s, 10 attempts then dead-letter) + persistent
  `jti` replay store (`signal_replay`, 24h TTL). See
  `docs/revocation.md`.
- SLSA provenance generator + cosign image signing: new
  `.github/workflows/release.yml` (tag `v*` → cross-compiled
  binaries + SBOM + SLSA Level 3 provenance + signed container
  image on ghcr.io). CI SBOM step is now fail-closed. See
  `docs/release.md`.
- Per-hop attestation for chain hops (`VerifyAttested`): each
  hop's registered SPIFFE ID is checked through the attestor;
  unattested or expired-SVID hops are refused. Same-host only
  with the SPIRE Workload API. See `docs/chain.md`.

### Changed
- `AuditAppendErr` now reads the audit chain head and the
  retention anchor inside the transaction (advisory lock first);
  previously the head read went through the pool.
- Version 1.1.0 (`internal/observability.Version`, Helm chart,
  `openapi.yaml`, README).

### Fixed
- `openapi.yaml` now documents `POST /v1/agents/{id}/card/revoke`
  (63 paths).
## [1.2.0] — 2026-12-05

### Added
- Quota reserve in Postgres (`store.QuotaReserve`): the broker
  reserves quota immediately before minting, so the daily ceiling
  is exact across replicas. Implementation is a short transaction
  that takes `pg_advisory_xact_lock(hashtext(tenant_id))`, reads
  both counters inside the transaction and conditionally upserts —
  a single-statement CTE cannot atomically gate two counters (the
  `ON CONFLICT ... WHERE` re-check only sees its own row; verified
  live: the team counter over-counted to 12–13 at a tenant cap of
  10). The single-statement form is kept only as a fallback for
  queriers without transactions. Live-tested: 40 racers at cap 10
  → exactly 10 succeed, counts exactly 10, 5/5 runs. See
  `docs/ha.md`.
- Provider-side token revocation on revoke: `Revoke` now also
  revokes each revoked grant's refresh token at its upstream
  provider — GitHub `DELETE /applications/{client_id}/token`
  (404 = already revoked), Google `POST /oauth2.googleapis.com/revoke`,
  Slack `POST /slack.com/api/auth.revoke`. Best-effort and audited
  (`provider_revoke` allow/deny per grant); a provider failure
  never fails the local revoke, and a grant with no connection, no
  revoker, or a demo provider stays local-only. See
  `docs/revocation.md`.
- IdP CAEP receiver profiles (`internal/idpcaep`): `POST
  /v1/signals/idp/{provider}` accepts RS256-signed SETs pushed by
  Entra, Okta and Google, verified against the IdP's JWKS (cached,
  refetched on unknown kid). Event types: CAEP session-revoked,
  token-claims-change, credential-change; Google RISC
  account-disabled / account-purged /
  account-credential-change-required. A verified event revokes
  through the broker (no re-transmission); an unknown subject is
  accepted (202) but not applied, and audited. A provider with no
  profile configured refuses all signals. See `docs/revocation.md`.
- Postgres-backed idempotency store (`internal/idempotency`,
  `idempotency_keys` table): when `DATABASE_URL` is set, exchange/
  mint retries replay on any replica, capped at 10,000 rows
  (expired rows and the oldest rows past the cap are pruned on
  Put). The in-memory store remains the default without Postgres.
  Live-tested cross-replica. See `docs/ha.md`.
- `helm template` and `helm lint` in CI (defaults, ingress-enabled
  and in-process-TLS renders) and in `scripts/verify.sh` (skipped
  when helm is not installed). Helm 3.18.0 verified locally.

### Changed
- Version 1.2.0 (`internal/observability.Version`, Helm chart,
  `openapi.yaml` (63 paths), README).
- `openapi.yaml` gains `POST /v1/signals/idp/{provider}`.
- Quota counters and the idempotency store are no longer
  per-replica when Postgres is configured; the v1.0 known gaps in
  `docs/ha.md` are closed for the Postgres deployment. The
  in-memory/file deployment keeps the old per-process behaviour.
## [1.3.0] — 2026-12-05

### Added
- Shared rate limiter (`AIP_RATE_LIMIT_STORE=memory|postgres|redis`;
  default postgres when `DATABASE_URL` is set): token buckets in
  `rate_limit_buckets` (row-locked `SELECT ... FOR UPDATE` allow)
  or Redis (one atomic Lua script). A per-agent ceiling is enforced
  once across replicas, not once per replica. Both backends fail
  closed on error. See `docs/rate-limiting.md`.
- Shared revocation cache: revocations recorded in the
  `revocations` table; every `Exchange` consults it, so a revoke
  on one replica denies on every other — even one that missed the
  SSF signal or whose store still shows the subject live. See
  `docs/revocation.md`.
- Cross-host per-hop attestation: `chain.VerifyAttested` attests
  every hop; hops with an `attest_endpoint` are verified through
  the SPIRE server (`AIP_ATTESTOR=spire-server` /
  `AIP_REMOTE_ATTESTOR=spire-server`, spire-api-sdk v1.2.4: entry
  exists + agent not banned + SVID unexpired) or a peer AIP server
  (`AIP_REMOTE_ATTESTOR=http-peer`, `POST /v1/attest/remote`,
  bearer `AIP_ATTEST_PEER_TOKEN`, no SVID bytes cross the wire).
  See `docs/attestation.md`, `docs/chain.md`.
- Multi-replica behaviour test (`internal/multireplica`): two
  wired brokers against one Postgres — shared rate limit, shared
  revocation, cross-host attestation. See `docs/ha.md`.
- `Agent.AttestEndpoint`: the base URL of the AIP server that can
  attest an agent on another host (empty = this host).
## [1.4.0] — 2026-12-05

### Added
- Shared/persisted DEK store: per-team DEKs (wrapped under the
  master key) are persisted in Postgres (`dek_keys` table) when
  `DATABASE_URL` is set, so any replica can decrypt a refresh token
  sealed by another replica. New `vault.DEKStore` interface
  (`LoadDEKs` / `LoadAllDEKs` / `InsertDEK` insert-if-absent /
  `UpdateDEK` / `DeleteDEKs` / `DeleteTenantDEKs`) implemented by
  `store.PostgresDEKStore`; the in-memory vault stays the local-mode
  default. Master rotation re-wraps persisted DEKs; shredding
  deletes them. See `docs/secrets.md` and `docs/ha.md`.
- Two-replica live tests: replica A seals, replica B exchanges
  (`TestTwoReplicaExchangeSharedDEK` at the broker layer,
  `TestSharedDEKLiveTwoReplicas` against real Postgres 16), plus
  wrong-master-key fails closed and concurrent DEK creation
  converging on one DEK. Live two-binary smoke test: replica A
  seeds, replica B exchanges the demo grant; a wrong-master replica
  gets `vault decrypt failed`.

### Fixed
- A replica with a warm DEK cache kept decrypting after another
  replica shredded the team. With a shared store the vault now
  reloads the scope from the store on every decrypt, so the store
  is the source of truth and a shred takes effect on all replicas
  immediately (found by `TestSharedDEKShredAcrossReplicas`).

## [1.0.0] — 2026-12-05

### Added
- HA fail-closed: Postgres advisory lock (`pg_advisory_xact_lock`
  per tenant) serialises audit-chain appends across replicas;
  Helm chart with PodDisruptionBudget, liveness/readiness probes
  on `/healthz`, resource limits, pod anti-affinity, rolling update
  (`maxUnavailable: 0`), ingress + TLS values. See `docs/ha.md`.
- In-process TLS: `AIP_TLS_CERT` / `AIP_TLS_KEY` (or
  `--tls-cert` / `--tls-key`); min TLS 1.2; exactly one of cert/key
  is a startup fatal. See `docs/tls.md`.
- Per-team policy: `Policy.team_id` (team-scoped policies apply
  only to their team; conjunctive evaluation means a team policy
  can only narrow a tenant policy) and `Policy.max_calls_per_day`
  (team and tenant daily quotas, counted on successful exchanges
  only, reset UTC midnight). See `docs/api.md`.
- Idempotency keys on `POST /v1/exchange` and `POST /v1/mint`
  (24h, in-memory per replica; only 200s replayed, byte-identical,
  `X-Idempotency-Replayed: true`).
- Cursor pagination (`?limit=` default 50/max 200, `?cursor=`,
  `next_cursor`) on all list endpoints.
- New resources: `GET /v1/sessions`, `GET /v1/sessions/{id}`,
  `GET /v1/revocations`, `GET /v1/permission-sets`,
  `GET /v1/tools` (derived view over policies).
- `aip` CLI (`cmd/aip`): `login`, `health`, `exchange`, `mint`,
  `revoke`, `list`, `get-session` over the same REST API; session
  cookie stored at `~/.aip/session.json` (0600).
- Release engineering: `CHANGELOG.md`, `MAINTAINERS`,
  `docs/release.md` (signed-tag + SBOM process); CI validates
  `openapi.yaml` parses (41 paths) and builds the CLI.
- `openapi.yaml` fixed: it was invalid YAML (two unquoted
  summaries); it now parses.

### Changed
- Version 1.0.0 (`internal/observability.Version`, Helm chart,
  `openapi.yaml`, README).
- `PostgresStore` gains `ListSessions`; `policies` table gains
  `team_id` and `max_calls_per_day` (with `ALTER TABLE ... ADD
  COLUMN IF NOT EXISTS` for existing databases).

### Known limitations (honest)
- Idempotency store and daily quota counters are in-process, so
  their effective ceilings are per replica (replicas × cap).
  A shared store/counter is a v1.1 item.
- No live multi-replica Kubernetes test has been run (no cluster
  in the dev VM); `helm template` was not run (no `helm` binary) —
  templates were validated with Go's `text/template` parser.
- SLSA provenance generator and cosign image signing are post-1.0
  items; the SBOM step exists in CI but is best-effort.

## [0.5.1] — 2026-12-05

- Tool registry with description hash (SHA-256 of canonical tool
  description + input schema, verified before the PDP) and signed
  Agent Cards (Ed25519), MCP (`POST /mcp`) and A2A (`POST /a2a`)
  gateway on the same execution path as the REST gateway.

## [0.5.0] — 2026-12-05

- Live Docker adapter (real Engine API calls), conformance +
  portability suite, live Postgres 16 conformance green,
  `docker compose config` validated.

## [0.4.3] — 2026-12-05

- Sub-agent chain verification (broker-verified `act_chain`,
  permission intersection, per-tenant depth), per-team DEK,
  master-key rotation, crypto-shredding.

## [0.4.2] — 2026-12-05

- Real SPIRE gRPC Workload API client, SSF/CAEP real-time
  revocation with measured latency (`GET /v1/signals/latency`).

## [0.4.1] — 2026-12-05

- Rate limiting (token bucket, per-agent/grant/destination) and
  DPoP/WIMSE proof tokens.

## [0.4.0] — 2026-12-05

- OTEL observability (traces, metrics, structured logs, redaction),
  merged to main and pushed; live Railway demo deployed.
- Step-up approval workflow (v0.4a, merged locally).
- Signed hash-chained audit + SIEM export (v0.4c).

## [0.3.0] — 2026-12-05

- Real OAuth providers (GitHub/Google/Slack), SCIM 2.0, audit sync
  from local mode, Modal/Vercel/Cloudflare/Microsandbox adapters.

## [0.2.0] — 2026-12-05

- Postgres store, SPIRE attestation stub, OPA/Cedar PDP,
  E2B/Daytona adapters.

## [0.1.0] — 2026-12-05

- Initial scaffold: broker/exchange/mint/revoke, multi-tenancy +
  RBAC, OIDC, policy + gateway, local/Northflank adapters, laptop
  mode, UI, Docker Compose, Helm skeleton, OpenAPI 3.1.
