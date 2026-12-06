# Agentic Identity Platform

> **v1.5.0.** Self-hosted, provider-agnostic agentic identity security: workload identity, human delegation, a credential broker, per-call policy and a gateway that injects credentials — so a rogue agent never holds a long-lived secret.

Apache 2.0 · Go (free Apache-2.0/BSD dependencies only) · No Kubernetes required · Runs on a laptop or in BYOC.

Based on the architecture spec in `docs/architecture.md` (v1.3, 37 pages): seven layers, one contract per layer, pluggable sandbox runtimes.

## What works in v1.5 (new since v1.4)

- **Full Cedar engine option** — `AIP_PDP=cedar-full` runs the
  real Cedar authorizer (`cedar-policy/cedar-go` v1.8.0,
  Apache-2.0) over Cedar language policies
  (`AIP_CEDAR_POLICIES` points at a `.cedar` file; see
  `examples/cedar/policies.cedar`). Permit/forbid, `when`
  conditions on entity attributes and context, forbid-wins.
  Stored-policy applicability, quotas, and denied-tools still
  apply first, and a Cedar Allow for a high-impact tool still
  steps up. Parity with the built-in engine is proven by
  `TestCedarFullParity`. See `docs/pdp.md`.
- **Replica-kill live test + Helm Postgres wiring** —
  `TestReplicaKillTwoBinaries` runs two real server binaries
  against one Postgres: SIGKILL one replica, the other keeps
  serving, the audit chain still verifies, and a revocation
  made on the survivor is honoured after the killed replica
  restarts. The Helm chart now actually wires `DATABASE_URL`
  (`database.url` for dev/kind, `database.existingSecret` for
  production) — before v1.5 the chart never set it, so two
  replicas would each have run the in-memory store. A live
  Kubernetes test is still blocked in this VM (no container can
  start — runc `setns: operation not permitted`, even
  `--privileged`); `scripts/k8s/install-kind.sh` is the
  runnable kind test for a machine with working Docker. See
  `docs/ha.md`.

## What works in v1.4 (new since v1.0)

- **Shared/persisted DEK store** — per-team DEKs (wrapped under
  the master key) are persisted in Postgres (`dek_keys` table) when
  `DATABASE_URL` is set, so any replica can decrypt a refresh token
  sealed by another replica. New `vault.DEKStore` interface,
  implemented by `store.PostgresDEKStore`; the in-memory vault stays
  the local-mode default. Master rotation re-wraps persisted DEKs;
  shredding deletes them. A replica with the wrong master key fails
  closed. See `docs/secrets.md` and `docs/ha.md`.

## What works in v0.3 (new since v0.2)

- **Real OAuth providers** — GitHub / Google / Slack behind the
  `broker.Provider` interface: `GET /auth/connect?provider=…`
  (PKCE S256), `GET /auth/oauth/callback` (refresh token encrypted
  into a Connection immediately, never returned), audience-based
  routing in Exchange, and a loud failure when a real provider is
  not configured — never a silent demo fallback. The demo provider
  still mints clearly-labelled `demo_at_…` tokens. See
  `docs/oauth-providers.md`.
- **SCIM 2.0 provisioning** — `internal/scim`: Users list/create/
  get/replace/patch/delete + Groups, bearer-token auth, IdP group →
  role mapping, and deprovisioning that cascades revocation of all
  the user's grants (a deprovisioned user can never exchange
  again). See `docs/idp.md`.
- **Audit sync from local mode** — `internal/auditsync`: watermarked,
  at-least-once push to the team server every 60s, deduped by event
  ID on receipt (`POST /v1/audit/sync`), `POST /v1/audit/sync-now`,
  `GET /v1/audit/sync/status`. See `docs/audit-sync.md`.
- **Modal / Vercel / Cloudflare / Microsandbox adapters** — same
  honest pattern as E2B/Daytona: clear "not configured" error
  without credentials, no live API call claimed. See
  `docs/adapters/modal-vercel-cloudflare-microsandbox.md`.

## What works in v0.2 (new since v0.1)

- **Postgres store** — `store.Store` interface; in-memory + JSON file
  DB stays the default for local mode, Postgres (pgx, BSD, free)
  via `DATABASE_URL` for server mode. Same contract tested against
  both backends. Live Postgres conformance is skipped without a
  real Postgres — see `docs/postgres.md`.
- **SPIRE / SVID attestation** — `internal/attest`: SPIFFE ID
  validation, an `Attestor` interface, a dev-only `LocalAttestor`,
  and a real SPIRE Workload API gRPC client (v0.4d, go-spiffe
  v2.6.0, free) that fetches genuine X.509 SVIDs and fails closed
  when the agent is unreachable; `SVIDCache` watches for rotation.
  The broker enforces attestation when an attestor is configured;
  `/v1/attest` attests one agent. See `docs/attestation.md`.
- **SSF/CAEP revocation signals** — `internal/signals` (v0.4d):
  every broker revoke transmits a signed CAEP event to local
  consumers and HTTP receivers; `POST /v1/signals/receive`
  verifies and applies inbound signals idempotently;
  `GET /v1/signals/latency` reports measured propagation latency
  against the 10s target. See `docs/revocation.md`.
- **PDP option** — `AIP_PDP=builtin|opa|cedar`: built-in engine
  (default), OPA over HTTP (free, Apache 2.0), or a labelled
  Cedar-compatible subset. All fail closed. See `docs/pdp.md`.
- **E2B + Daytona adapters** — same honest pattern as Northflank:
  configured via env, clear "not configured" error without
  credentials, no live API call claimed. See
  `docs/adapters/e2b-daytona.md`.

## What works in v0.1

- **API** — versioned REST, OpenAPI 3.1 (`openapi.yaml`, 63 paths): `POST /v1/exchange` (RFC 8693-style), `POST /v1/mint`, `POST /v1/revoke`, tenants, teams, grants, connections, policies, agents, audit, sessions, revocations, permission-sets, tools. **v1.2 adds** Postgres-backed quota reserve (exact ceilings across replicas), provider-side token revocation on revoke, IdP CAEP receivers (Entra/Okta/Google), a Postgres-backed idempotency store, and `helm template`/`helm lint` in CI. See `docs/api.md`, `docs/ha.md`, `docs/revocation.md`.
- **Multi-tenancy with teams** — tenants, team workspaces, RBAC roles: Tenant Admin, SecOps, Team Admin, Agent Owner, User, Auditor.
- **IdP integration** — generic OIDC (Entra / Okta / Google as configurable providers) with discovery, PKCE and RS256 ID-token verification; local dev login for testing. **SCIM 2.0 is implemented in v0.3** — `/scim/v2/Users` + `/scim/v2/Groups`, bearer-token auth, deprovision cascades revocation; see `docs/idp.md`.
- **Credential broker** — refresh tokens envelope-encrypted (AES-256-GCM, per-tenant DEK, local KMS key), mint short-lived (5 min) access tokens, **never returns a refresh token**. Demo provider mints clearly-labelled `demo_at_…` tokens; real providers (GitHub/Google/Slack) are connected in v0.3 — see `docs/oauth-providers.md`.
- **Policy + gateway** — per-call allow/deny/step-up (high-impact tools need human approval), session call budget, allow-listed hosts; egress proxy injects the token for an allowed destination only and redacts it from responses. **Step-up is a real workflow in v0.4a** — a stepped-up call returns 202 with a pending approval, a human approves/denies it in the Approvals inbox, and the original call resumes exactly once; critical actions need two distinct approvers. See `docs/approvals.md`.
- **Rate limiting + DPoP proof tokens (v0.4b)** — token-bucket ceilings per agent (60/min), grant (30/min) and destination (20/min), configurable per policy (narrow-only), breach = 429 + Retry-After + audit + metric. DPoP (RFC 9449, Ed25519) binds tokens to method/URL/access-token hash; the gateway verifies the proof before injecting, so a stolen bearer token does not replay. Documented exception tokens for CLIs/SDKs: 5–15 min, narrowed scopes, justification, DPoP-bound when a public key is supplied, auto-revoked on session end. See `docs/rate-limiting.md` and `docs/proof-tokens.md`.
- **Shared rate limiter + revocation cache + cross-host attestation (v1.3)** — the limiter is shared across replicas (Postgres `rate_limit_buckets`, row-locked allow, default in server mode; or Redis, one atomic Lua script; `AIP_RATE_LIMIT_STORE`). Revocations are recorded in a shared `revocations` table and consulted on every exchange, so a revoke on one replica denies on every other. Chain hops on other hosts are attested via the SPIRE server (`AIP_ATTESTOR=spire-server`) or a peer AIP server (`POST /v1/attest/remote`, `AIP_REMOTE_ATTESTOR=http-peer`, bearer peer token, no SVID bytes cross the wire). Multi-replica behaviour is live-tested in `internal/multireplica` (two brokers, one Postgres). See `docs/rate-limiting.md`, `docs/revocation.md`, `docs/attestation.md`, `docs/ha.md`.
- **Sandbox adapters** — interface `Create/Destroy/Attest/InjectPlaceholder/RouteEgress/Observe` with two adapters: `local` (dev stub, honestly labelled *not* a security boundary) and `northflank` (Northflank egress proxy as `RouteEgress`; returns a clear error when not configured — **no live Northflank integration is claimed**).
- **UI** — single UI, two views: **Platform controls** (tenants, policies, registry, audit, revocation centre) and **User controls** (my grants, my consents, connected accounts, per-agent permissions, my activity). Same API/UI locally and against a team server.
- **Laptop mode** — single binary `aipd`, localhost-only, OS keychain where available, encrypted local vault; see `docs/laptop.md`.
- **Secrets integration** — `SecretProvider` interface (`Get` /
  `MintLease` / `Rotate` / `Revoke` / `RevokeAll`) with free /
  open-source backends only: built-in local vault, Infisical MIT
  core (self-hosted, free — Advanced paid dynamic secrets are NOT
  used), OpenBao (MPL, free, Vault-compatible, true dynamic
  secrets), and cloud secret managers via workload identity. The
  broker is the only reader; agents get placeholders only. See
  `docs/secrets.md`. No paid enterprise tier is needed to run the
  platform.
- **Tests** — `go test ./... -count=1 -race` covers exchange /
  mint / revoke, policy, gateway, vault, auth (real JWKS), secrets
  providers, API RBAC, and local E2E (real server in-process +
  real `aipd`/server binary in laptop mode). See
  `docs/enterprise-readiness.md` for what is tested, what was
  fixed, and what is still stubbed.

## What is new in v1.0

- **HA fail-closed** — Postgres advisory lock per tenant for audit-chain appends (live-tested against Postgres 16); Helm chart with PDB, liveness/readiness probes, resource limits, pod anti-affinity. See `docs/ha.md`.
- **In-process TLS** — `AIP_TLS_CERT` / `AIP_TLS_KEY`, min TLS 1.2, half-config fails at startup. See `docs/tls.md`.
- **Per-team policy + quotas** — `team_id`-scoped policies that can only narrow tenant policy, `max_calls_per_day` caps. See `docs/api.md`.
- **API completeness** — Idempotency-Key on exchange/mint, cursor pagination everywhere, sessions / revocations / permission-sets / tools resources, `aip` CLI (`cmd/aip`). See `docs/api.md`.
- **Release engineering** — `CHANGELOG.md`, `MAINTAINERS`, `docs/release.md`; CI validates `openapi.yaml` and builds the CLI.

## What is stubbed / not yet built

| Item | Status in v1.0 |
|---|---|
| Real OAuth providers (GitHub/Google/Slack) | Implemented (connect flow, audience routing, loud failure when unconfigured); provider-side revocation on revoke is still open |
| SCIM provisioning | Implemented (Users/Groups, deprovision cascade); bulk + wider filters are still open |
| Postgres store | Implemented via `DATABASE_URL` — **live conformance green against Postgres 16** (v0.5), including team-policy round-trip and the advisory-lock test (v1.0) |
| SPIRE / SPIFFE SVIDs | Real gRPC Workload API client (v0.4d); not yet tested against a live SPIRE agent |
| OPA/Cedar policy engine | Built-in (default), OPA client, Cedar-compatible subset — all fail closed |
| E2B/Daytona/Modal/Vercel/Cloudflare/Microsandbox adapters | Written, not live-tested (no credentials); Docker adapter is live (v0.5) |
| Live Northflank / cloud adapter API calls | Adapters record sessions + return egress config; live cloud calls need provider credentials |
| Audit sync to team server (local mode) | Implemented (watermarked, deduped, tested); signed hash-chained audit + SIEM export in v0.4c |
| Secure Enclave / TPM-backed keys | Keychain / Secret Service where available; v0.1 reports the actual backend honestly |
| Step-up approval workflow | Implemented in v0.4a (202 → approve/deny → resume once; critical = two approvers); approver push notification is a follow-up — see `docs/approvals.md` |
| Rate limiting / abuse controls | Implemented in v0.4b (token bucket, per-agent/grant/destination); **shared across replicas in v1.3** (Postgres row-locked buckets by default in server mode, or Redis Lua; `AIP_RATE_LIMIT_STORE`) |
| Master-key / DEK rotation (built-in vault) | Implemented in v0.4e (per-team DEK, master rotation, crypto-shredding); **shared/persisted DEKs in Postgres in v1.4** — any replica decrypts a token sealed by another; wrong-master replica fails closed |
| Docker Compose | `docker compose config` validated; `docker compose up` cannot run in the dev VM (runc `setns` denied) — see v0.5 notes |
| HA multi-replica | Advisory lock + Helm PDB/probes in v1.0; **shared rate limiter + shared revocation cache in v1.3**, live-tested with two brokers against one Postgres (`internal/multireplica`); **no live multi-replica K8s test yet** (no cluster in the dev VM); idempotency + quota counters + registry + SSF replay/outbox are shared in Postgres since v1.1; shared DEK store in v1.4 (two-replica exchange live-tested) — see `docs/ha.md` |
| Docker Compose | `docker compose config` validated; `docker compose up` cannot run in the dev VM (runc `setns` denied) — see v0.5 notes |
| In-process TLS | Implemented in v1.0 (`AIP_TLS_CERT`/`AIP_TLS_KEY`, min TLS 1.2) — see `docs/tls.md` |
| Idempotency / pagination / CLI | Implemented in v1.0 — see `docs/api.md` |
| SSF/CAEP revocation | Implemented (v0.4d): signed SETs, revocation cache, latency measurement; **shared revocation cache in v1.3** (revocations table, consulted on every exchange); retry/backoff outbox + persistent jti replay store in v1.1 |
| Docker adapter | **Implemented in v0.5 with real Engine API calls** (create/attest/inject/destroy live-tested; container start blocked in this VM — runc `setns` denied — see `docs/adapters/docker.md`) |
| Conformance + portability suite | **Implemented in v0.5** (`internal/conformance`): no-secret-in-sandbox, secret-scan, destroy-removes, cross-tenant, two-adapter portability — see `docs/conformance.md` |
| Sub-agent chain verification | Implemented in v0.4e — broker verifies `act_chain`, mints with the intersection of every hop's live grants, per-tenant depth (default 3, max 10); **cross-host per-hop attestation in v1.3** (SPIRE server query or HTTP peer attestation) — see `docs/chain.md` |
| Tool registry + description hash | Implemented in v0.5b (SHA-256 of name + description + input schema, verified before every call on REST/MCP/A2A; tampered or missing description refused); registry persisted in Postgres since v1.1 — see `docs/tool-registry.md` |
| Signed agent cards (A2A) | Implemented in v0.5b (Ed25519, `AIP_CARD_SIGNING_KEY` for a stable key, ephemeral otherwise); revocation list in v1.1; cross-platform trust is a follow-up |
| MCP / A2A gateway | Implemented in v0.5b (`POST /mcp`: initialize/ping/tools/list/tools/call; `POST /a2a`: message/send) — both route through the same PDP → broker → gateway path as REST, no bypass — see `docs/mcp-a2a.md` |

## Verification — prove it works, don't just compile it

```sh
./scripts/verify.sh
```

One command: static gates (`gofmt`, `go vet`, `go test -race`),
then it builds the real server, starts it from a clean data dir
on localhost, and drives the flows over real HTTP — dev login,
exchange, gateway inject/redact, mint, audit, SCIM, audit sync,
OTEL, adapters, step-up, revoke — capturing evidence to
`verification/evidence/<timestamp>/`. Exit code 0 only when
every check passes. See `docs/verification.md` and the skill in
`skills/verify/SKILL.md` (pstack-style: Launch / Doctor / Drive /
Evidence / Cleanup, plus a `skills/verify/features/` map, one
file per feature).

## Enterprise readiness

`docs/enterprise-readiness.md` is the pre-production checklist:
what is tested, the bugs the tests found and fixed, what is still
stubbed, and the known v0.1 boundaries (dev-mode session auth for
minting endpoints, bearer replay within TTL, local adapter not being
a security boundary). Read it before deploying beyond a laptop.

## Quick start — laptop (no Docker, no Kubernetes)

```sh
# Build (Go 1.24+)
go build -o /tmp/aip-server ./cmd/server
# Run in local mode — localhost only, personal tenant
AIP_DATA_DIR=/tmp/aip-data AIP_DEV_LOGIN=true /tmp/aip-server --mode=local --addr=127.0.0.1:8080
# Open http://127.0.0.1:8080/ui — dev-login as admin@acme.example
```

Or with the daemon:

```sh
go build -o /tmp/aipd ./cmd/aipd
/tmp/aipd serve --addr 127.0.0.1:8080
```

## Quick start — Docker Compose (laptop or server)

```sh
docker compose up --build
# http://localhost:8080/ui
```

See `docs/deployment.md` for server / BYOC deployment, `docs/laptop.md` for the laptop threat model, `docs/idp.md` for IdP setup.

## Try the API

```sh
# Login (dev) and save the session cookie
curl -s -c cookies.txt -H 'Content-Type: application/json' \
  -d '{"email":"admin@acme.example"}' http://localhost:8080/auth/dev-login
# Exchange a grant for a short-lived token (demo provider)
curl -s -b cookies.txt -H 'Content-Type: application/json' \
  -d '{"grant_id":"grt_demo","audience":"api.github.com","tool":"http.fetch"}' \
  http://localhost:8080/v1/exchange
# Revoke it — the next exchange must fail
curl -s -b cookies.txt -H 'Content-Type: application/json' \
  -d '{"kind":"grant","id":"grt_demo","reason":"demo"}' http://localhost:8080/v1/revoke
```

## Repo layout

```
cmd/server          API + UI server (server and local modes)
cmd/aipd            laptop local daemon (thin wrapper, localhost only)
internal/store      Store interface + in-memory DB + Postgres store (pgx)
internal/attest     SPIFFE ID validation + Attestor interface (local / real SPIRE gRPC client) + SVID rotation cache
internal/signals    SSF/CAEP revocation signals (signed SETs, hub, revocation cache, latency stats)
internal/policy     built-in PDP + OPA client + Cedar-subset PDP
internal/store      tenants/teams/users/agents/grants/connections/policies/audit
internal/vault      AES-256-GCM envelope encryption
internal/broker     RFC 8693 exchange, machine-secret leases, cascading revoke
internal/policy     per-call PDP (allow/deny/step-up)
internal/gateway    egress proxy: inject token, redact response
internal/adapters   sandbox runtime contract + local + Northflank adapters
internal/auth       OIDC (generic) + HMAC session cookies + RBAC
internal/localkeychain  laptop key storage (Keychain / Secret Service / file)
internal/api        REST handlers + RBAC
internal/web        server-rendered UI (same API/UI local or server)
skills/verify     pstack-style verification skill + feature map
scripts/verify.sh verification harness (real server, real HTTP, evidence)
verification/evidence/  harness evidence (git-ignored, per-run)
deploy/helm         Helm chart skeleton
docs/               architecture, laptop, IdP, deployment, adapters, roadmap
```

## Contributing, security, governance

- `CONTRIBUTING.md` — how to contribute, DCO sign-off required on every commit.
- `SECURITY.md` — how to report vulnerabilities.
- `CODE_OF_CONDUCT.md`, `GOVERNANCE.md` — maintainer model, RFC/ADR process.
- All commits must include `Signed-off-by: <name> <email>` (DCO).

## Licence

Apache License 2.0 — see `LICENSE`.
