# Changelog

All notable changes to the Agentic Identity Platform, in
Keep-a-Changelog style. Dates are in Asia/Singapore.

## [Unreleased]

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
