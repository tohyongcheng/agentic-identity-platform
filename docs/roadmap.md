# Roadmap

## v0.1 (this release) — done

API + broker + policy + gateway, multi-tenancy/RBAC, OIDC, UI (platform +
user views), local + Northflank adapters, laptop mode, tests, CI, SBOM.

## v0.2 — done (this release)

- Postgres store behind the `store.Store` interface (in-memory
  default, Postgres via `DATABASE_URL`); live conformance test
  skips without a real Postgres — run it before production.
- SPIRE / SVID attestation: SPIFFE ID validation, `Attestor`
  interface, dev attestor, SPIRE stub (gRPC Workload API client
  is the next step); broker enforces attestation when configured.
- OPA client + Cedar-compatible subset behind the PDP interface;
  built-in engine stays the default; all fail closed.
- E2B + Daytona adapters (honest: no live API calls claimed).

## v0.3 — done (this release)

- Real OAuth providers (GitHub/Google/Slack) behind the Provider
  interface: connect flow (`/auth/connect`, PKCE S256), refresh
  tokens encrypted into Connections, audience-based routing in
  Exchange, loud failure when a real provider is not configured
  (never a silent demo fallback). See `docs/oauth-providers.md`.
- SCIM 2.0 provisioning (Users/Groups, bearer-token auth, group →
  role mapping, deprovision cascades revocation). See `docs/idp.md`.
- Audit sync from local mode to the team server: watermarked,
  at-least-once, deduped by event ID, 60s background push +
  `/v1/audit/sync-now` + `/v1/audit/sync/status`. See
  `docs/audit-sync.md`.
- Modal / Vercel / Cloudflare / Microsandbox adapters (honest:
  no live API calls claimed). See
  `docs/adapters/modal-vercel-cloudflare-microsandbox.md`.

## v0.4b — done

- Rate limiting (spec §10, §22): token-bucket ceilings per agent
  (60/min), grant (30/min) and destination (20/min), resolved
  from policy (most restrictive wins, narrow-only), enforced in
  Exchange (agent + grant), MintLease (agent) and GatewayCall
  (destination). Breach returns 429 + Retry-After and is audited
  (`rate_limit` deny) and metered (`aip.rate_limit.breaches`).
  `GET /v1/rate-limits` reports remaining tokens. See
  `docs/rate-limiting.md`.
- DPoP / WIMSE proof tokens (spec §5, §10): `internal/proof`
  `ProofToken` interface with a DPoP (RFC 9449, Ed25519)
  implementation; broker issues a proof bound to the downstream
  method/URL/access-token hash, the gateway verifies it before
  injecting (a stolen bearer token alone does not replay);
  presented-proof enforcement on Exchange is opt-in
  (`AIP_PROOF_ENFORCE=true`, `AIP_DPOP_KEY` for a stable key).
  Exception tokens for CLIs/SDKs: 5–15 min, narrowed scopes,
  justification, review date, DPoP-bound when a public key is
  supplied, auto-revoked on session end. See
  `docs/proof-tokens.md`.
## v0.4c — done

- Signed hash-chained audit (spec §11): per-tenant SHA-256 chain
  (`seq`/`prev_hash`/`hash`, assigned by `AuditAppend` in both
  stores), `GET /v1/audit/verify` (409 names the first broken
  link), retention pruning with an anchor (`POST /v1/audit/prune`,
  per-tenant schedule, default 90 days), and audit-record
  completeness (permission set, token expiry, approver, redacted
  arguments, data classification). SIEM export: file (JSONL) and
  webhook sinks (`AIP_SIEM_FILE` / `AIP_SIEM_WEBHOOK_URL`),
  best-effort, `POST /v1/audit/export-now` as the recovery path;
  audit-sync verifies incoming hashes and rejects tampered events.
  See `docs/audit.md`. Not yet: WORM store, key-based signing,
  SSF/CAEP (v0.4d), multi-replica chain serialisation (needs a DB
  advisory lock).
## v0.4d — done (this branch)

- Real SPIRE gRPC Workload API client (spec §5): `SpireWorkloadAPI`
  on the free go-spiffe library (v2.6.0) — fetches real X.509 SVIDs
  from the agent socket, fails closed when the agent is unreachable,
  never invents an SVID; `SVIDCache` watches the X.509 context
  stream and logs rotations. See `docs/attestation.md`.
- SSF/CAEP real-time revocation (spec §11): broker `Revoke`
  transmits a signed CAEP SET (HS256, stdlib) to local consumers
  (revocation cache, broker) and HTTP receivers
  (`AIP_SSF_RECEIVERS`); `POST /v1/signals/receive` verifies and
  applies inbound signals idempotently without echo;
  `GET /v1/signals/latency` reports measured propagation latency
  against the 10s target (live smoke test: 68µs in-process, 0 over
  target); OTEL `aip.revocation.latency` histogram. See
  `docs/revocation.md`.

## v0.5 — done (this branch)

- Docker adapter (`internal/adapters/docker.go`): the first adapter
  with real API calls — Docker Engine API over the unix socket,
  one container per session, `NetworkMode: none` by default,
  placeholder injected via the archive API into `/run/aip/<name>`.
  Live-tested against the real daemon (Ping, create record, Attest,
  Inject + ReadFile round-trip, Destroy); container *start* is
  blocked in this VM (runc `setns` denied — see
  `docs/adapters/docker.md`) and `Create` reports that failure
  honestly. See `docs/adapters/docker.md`.
- Conformance + portability suite (`internal/conformance`):
  no-secret-in-sandbox, secret-scan, destroy-removes,
  cross-tenant-isolation, and a two-adapter portability check.
  Passes on local, on the mem test adapter, and on the Docker
  adapter against a fake Engine API; the live-engine run skips
  honestly where container start is blocked. The suite caught a
  real bug: the local adapter's `Attest` succeeded for destroyed
  sessions (fixed). See `docs/conformance.md`.
- Live Postgres: `TestPostgresLiveConformance` run green against
  real Postgres 16.15 (fresh database required per run — the
  conformance assertions assume no pre-existing rows).
- Docker Compose: tested end to end (see below).

## v0.4 — in progress

- OpenTelemetry observability (this branch): OTEL SDK, OTLP/HTTP
  + stdout exporters, traces across HTTP/broker/gateway/vault/
  SCIM/OAuth/audit-sync/adapters, metrics, trace-correlated
  structured logs, `/healthz` OTEL status, graceful shutdown so
  the batcher flushes. See `docs/observability.md`.

## v0.4e — done (this branch)

- Sub-agent chain verification (spec §6, audit gap 6): the broker
  verifies `act_chain` itself — every hop must hold a live grant
  for the same user/tenant, be registered and unsuspended, no
  cycles, leaf is the root grant's agent, length within the
  tenant's `max_delegation_depth` (default 3, clamped [1, 10],
  settable via `POST /v1/tenants` / `PUT /v1/tenants/{id}`).
  The token is minted with the **intersection** of every hop's
  live grant permissions, reported as `effective_permissions`, and
  the full verified chain is in every audit record. An empty
  scope list on a hop imposes no narrowing (identity element of
  the intersection). See `docs/chain.md`.
- Per-team DEKs (spec §8A, audit gap 8): refresh tokens are sealed
  under a per-team DEK wrapped by the master key; ciphertext
  format `aipv2:` + base64(version || nonce || ct); legacy
  bare-base64 ciphertexts are rejected. Team isolation is
  cryptographic — cross-team decryption fails (tested).
- Master-key / DEK rotation without restart (audit gap 8):
  `POST /v1/keys/rotate` (team-dek / master; master rotation
  re-wraps every DEK and rolls back on failure),
  `POST /v1/keys/shred` (team / tenant crypto-shredding).
  Old DEK versions stay decryptable until their leases expire.
  See `docs/secrets.md`.
- Version 0.4.3. Reconciliation note: v0.4b → 0.4.1, v0.4d →
  0.4.2, v0.4c stayed 0.4.0 — merge the v0.4 branches in order
  and take the highest version (see `docs/chain.md`).

## v0.4a — done (this branch)

- Step-up approval workflow (spec §7): a PDP `step_up` no longer
  collapses to a deny — the broker creates a pending approval and
  the exchange/gateway call returns 202 with its ID; a human
  approves/denies it (`POST /v1/approvals/{id}/approve|deny`),
  and the original call resumes exactly once with `approval_id`.
  Action classes (delete critical = two distinct approvers,
  send/write = one), 15-minute expiry (lazy, audited), no
  self-approval, no double voting, one denial ends it, arguments
  stored redacted, approval inbox tab in the UI. Approvals are
  `store.Approval` records (in-memory + Postgres). See
  `docs/approvals.md`.

## Verification harness — done

- Verification harness (pstack-style): `skills/verify/SKILL.md`
  + `skills/verify/features/` map + `scripts/verify.sh`, driving
  the real server over real HTTP and capturing evidence to
  `verification/evidence/<timestamp>/`. See
  `docs/verification.md`.


- Live Northflank / E2B / Daytona / Modal / Vercel / Cloudflare /
  Microsandbox API calls in the adapters (no credentials in this
  VM; the Docker adapter is the live reference — see v0.5 above),
  with a conformance test per provider (including the bypass
  check: direct IP, DNS, IPv6).
- Full Cedar engine option; SSF/CAEP retry queue + persistent jti
  replay store; IdP CAEP receiver profiles.
- Provider-side token revocation on revoke (e.g. GitHub
  `DELETE /applications/{client_id}/token`).
- SCIM bulk + wider filters; per-grant scope narrowing.

## v0.5b — done (this branch)

- Tool registry with description hash (spec §9): tools are
  registered with a SHA-256 hash of name + description + input
  schema; every call (REST gateway, MCP `tools/call`, A2A
  `message/send`) must present the description it acted on and is
  refused on mismatch, on a missing description, or when revoked.
  One execution path (`executeToolCall`) for all three protocols —
  registry check, PDP, broker exchange, destination-bound gateway
  call, audit. See `docs/tool-registry.md`.
- Signed agent cards (A2A): Ed25519-signed cards, issued via
  `POST /v1/agents/{id}/card`, served via
  `GET /.well-known/agent-card.json?agent_id=…`, verified
  (signature, issuer, expiry) before serving. Key from
  `AIP_CARD_SIGNING_KEY` (base64 32-byte seed); ephemeral without
  it. Registry is Postgres-backed in v1.1 (server mode) — tools and
  cards survive a restart, and card revocation is durable; see
  `docs/tool-registry.md`.
- MCP gateway (`POST /mcp`: initialize, ping, tools/list,
  tools/call) and A2A gateway (`POST /a2a`: message/send only).
  See `docs/mcp-a2a.md`.

## v1.0 — done 2026-12-05

- HA fail-closed: Postgres advisory lock per tenant for audit-chain
  appends (live-tested: two stores, 20 concurrent appends, all
  landed); Helm PDB, liveness/readiness probes, resource limits,
  anti-affinity, rolling update. See `docs/ha.md`. Known gap at
  v1.0: idempotency store and quota counters were per-replica —
  fixed in v1.1 (shared Postgres stores) and made atomic in v1.2
  (tx lock-first reserve). No live multi-replica K8s test yet (no
  cluster in the dev VM).
- In-process TLS (`AIP_TLS_CERT` / `AIP_TLS_KEY`, min TLS 1.2,
  half-config is a startup fatal); behind-a-proxy mode remains the
  default. See `docs/tls.md`.
- Per-team policy (`team_id`, `max_calls_per_day`, conjunctive
  narrowing only) and daily quotas. See `docs/api.md`.
- Idempotency keys on exchange/mint; cursor pagination on all list
  endpoints; new resources sessions / revocations /
  permission-sets / tools. `aip` CLI skeleton. See `docs/api.md`.
- Release engineering: `CHANGELOG.md`, `MAINTAINERS`,
  `docs/release.md`; CI validates `openapi.yaml` (41 paths, fixed
  two pre-existing YAML errors) and builds the CLI.
- SSF/CAEP real-time revocation and signed audit (hash-chained)
  landed earlier as v0.4d / v0.4c; Secure Enclave / TPM-backed
  local keys are still open.

## v1.1 — done 2026-12-05

- Shared idempotency store + shared daily quota counters in
  Postgres (`idempotency_keys`, `daily_quotas`) — multi-replica
  ceilings are exact, not replicas × cap; idempotency replays
  byte-identically across replicas. In-memory backends remain for
  local mode. See `docs/ha.md`, `docs/api.md`.
- Audit chain-head read inside the tx in `AuditAppendErr`
  (advisory lock first, then head + anchor read in the tx).
  Live-tested: `TestAuditAdvisoryLockLive` still green.
- Registry Postgres persistence (`registry_tools`,
  `registry_cards`): tools and Agent Cards survive a restart;
  card revocation list via `POST /v1/agents/{id}/card/revoke`,
  durable, re-issue clears it. See `docs/tool-registry.md`.
- SSF/CAEP: retry/backoff outbox for down receivers
  (`signal_outbox`, 10s retry loop, 1s doubling to 60s, 10
  attempts then dead-letter) + persistent `jti` replay store
  (`signal_replay`, 24h TTL). See `docs/revocation.md`.
- SLSA provenance generator + cosign image signing: new
  `.github/workflows/release.yml` (tag `v*` → cross-compiled
  binaries + SBOM + SLSA Level 3 provenance + signed container
  image on ghcr.io); CI SBOM step is now fail-closed (missing or
  empty SBOM fails the build). The release workflow runs for the
  first time on the v1.1.0 tag push — it has not run in this VM.
  See `docs/release.md`.
- Per-hop attestation for chain hops (`VerifyAttested`): each hop's
  registered SPIFFE ID is checked through the attestor; a hop that
  cannot be attested is refused. Same-host only with the SPIRE
  Workload API — cross-host hop attestation needs a SPIRE
  server-side query (follow-up). See `docs/chain.md`.

## v1.2 — done 2026-12-05

- Postgres quota reserve: short transaction under a per-tenant
  advisory lock, exact ceilings across replicas (a
  single-statement CTE cannot atomically gate two counters —
  verified live). See `docs/ha.md`.
- Provider-side token revocation on revoke (GitHub / Google /
  Slack), best-effort and audited. See `docs/revocation.md`.
- IdP CAEP receiver profiles: `POST /v1/signals/idp/{provider}`
  accepts RS256 SETs from Entra / Okta / Google, verified
  against the IdP JWKS. See `docs/revocation.md`.
- Postgres-backed idempotency store (`idempotency_keys`, capped
  at 10,000 rows), so exchange/mint retries replay on any
  replica. See `docs/ha.md`.
- `helm template` / `helm lint` in CI (defaults, ingress,
  in-process TLS) and in `scripts/verify.sh`.

## v1.3 — shared rate limiter + revocation cache + cross-host attestation (done 2026-12-05)

- **Shared rate limiter** (`AIP_RATE_LIMIT_STORE=postgres|redis|memory`;
  default postgres when `DATABASE_URL` is set): `rate_limit_buckets`
  (row-locked allow) or Redis (atomic Lua script). A per-agent
  ceiling is enforced once across replicas, not once per replica.
  Both backends fail closed on error. See `docs/rate-limiting.md`.
  Live-tested against Postgres 16 and Redis 7.
- **Shared revocation cache**: revocations recorded in the
  `revocations` table; every `Exchange` consults it, so a revoke
  on one replica denies on every other — even one that missed the
  SSF signal or whose store still shows the subject live. See
  `docs/revocation.md`.
- **Cross-host per-hop attestation**: `chain.VerifyAttested`
  attests every hop; hops with an `attest_endpoint` are verified
  through the SPIRE server (`AIP_ATTESTOR=spire-server` /
  `AIP_REMOTE_ATTESTOR=spire-server`, entry + agent lookup) or a
  peer AIP server (`AIP_REMOTE_ATTESTOR=http-peer`,
  `POST /v1/attest/remote`, bearer `AIP_ATTEST_PEER_TOKEN`, no
  SVID bytes ever cross the wire). Closes the v1.1 same-host
  limitation. See `docs/attestation.md`, `docs/chain.md`.
- **Multi-replica behaviour test** (`internal/multireplica`):
  two wired brokers against one Postgres — shared rate limit,
  shared revocation, cross-host attestation — live-tested, no K8s
  (no cluster in this VM). See `docs/ha.md`.
- Overlap note: v1.1 built shared idempotency / quotas / registry /
  SSF outbox and same-host per-hop attestation, and v1.2 built the
  Postgres quota reserve, provider revocation and IdP CAEP. v1.3
  does **not** duplicate those; it adds the three items above.
## v1.4 — done 2026-12-05

- Shared/persisted DEK store: per-team DEKs (wrapped under the
  master key) persisted in Postgres (`dek_keys`) when `DATABASE_URL`
  is set, so any replica decrypts a refresh token sealed by another.
  `vault.DEKStore` interface + `store.PostgresDEKStore`;
  insert-if-absent creation (concurrent first-DEK race converges
  on one DEK); master rotation re-wraps persisted DEKs; shredding
  deletes them; wrong-master replica fails closed; store outage
  fails closed. In-memory vault stays the local-mode default. See
  `docs/secrets.md` and `docs/ha.md`.
- Two-replica live tests (broker exchange + real Postgres 16) and a
  live two-binary smoke test (replica A seeds, replica B exchanges
  the demo grant). One real bug found by tests: a warm DEK cache
  outlived a shred by another replica — the vault now reloads the
  scope from the store on every decrypt.
- Version 1.4.0 in code, OpenAPI, Helm, README, CHANGELOG.

## v1.5 (next)

- Live multi-replica Kubernetes test (kill one pod, verify chain).
- Full Cedar engine option.

## v1.5 — done 2026-12-06

- Full Cedar engine option (`AIP_PDP=cedar-full`, cedar-go
  v1.8.0, Apache-2.0): real Cedar language policies, request
  mapping Agent/Action/Resource + context, stored-policy layers
  still apply first, high-impact Allow becomes step-up.
  `TestCedarFullParity` proves identical decisions to builtin
  on the core cases; example document in
  `examples/cedar/policies.cedar`. See `docs/pdp.md`.
- Replica-kill live test (`TestReplicaKillTwoBinaries`): two
  real server binaries, one Postgres — SIGKILL one replica,
  survivor keeps serving, audit chain verifies, revocation on
  the survivor is honoured after restart.
- Helm chart now wires `DATABASE_URL` (`database.url` /
  `database.existingSecret`); before v1.5 the chart never set
  it, so two replicas would each have run the in-memory store.
  `helm lint` + `helm template` (defaults, ingress, TLS) pass.
- Live Kubernetes test still blocked in this VM: no container
  can start (runc `setns: operation not permitted`, even
  `--privileged` / `seccomp=unconfined`); kind/k3s hit the same
  wall. `scripts/k8s/install-kind.sh` is the runnable kind test
  for a machine with working Docker. See `docs/ha.md`.
- Version 1.5.0 in code, OpenAPI, Helm, README, CHANGELOG.

## Omnigent slice — in progress (branch `integration-omnigent-slice`)

- `token-socket` binary (`cmd/token-socket`,
  `internal/tokensocket/`): serves one grant's exchange tokens at
  `GET /token` on a per-session Unix socket in Omnigent's
  credential-broker protocol; never serves stale, 503 on mint
  failure. Shipped in the Docker image (`/app/token-socket`).
- Northflank deploy guide (`deploy/northflank/README.md`): `aip`
  service + Postgres addon + per-session `token-socket` service,
  secret groups, GitHub OAuth app steps. No live Northflank run
  yet — first real deploy is the test of the guide.
- GitHub end-to-end proven in-VM with the real provider code
  against a local token endpoint (`TestOmnigentSliceGitHubEndToEnd`,
  `TestOmnigentSliceTokenRefresh`); harness gains 3 checks (47
  total). No live GitHub OAuth app and no live Omnigent session
  yet — see `docs/omnigent-slice.md` §7–§9.
