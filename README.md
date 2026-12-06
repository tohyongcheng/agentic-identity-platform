# Agentic Identity Platform

> **v1.5.0.** Self-hosted, provider-agnostic agentic identity security:
> workload identity, human delegation, a credential broker, per-call
> policy and a gateway that injects credentials — so a rogue agent
> never holds a long-lived secret.

Apache 2.0 · Go (stdlib-first) · No Kubernetes required · Runs on a
laptop or in BYOC · Free and open source — no paid tier for any
security control.

Based on the architecture spec ([v1.3, 37 pages](spec/)): seven
layers, one contract per layer, pluggable sandbox runtimes.

## What it is

Agents need credentials to do useful work, and giving them
long-lived secrets is how those secrets leak. This platform sits
between your agents and everything they touch:

```
agent ──(placeholder only)──> gateway ──(injects real token)──> GitHub / Google / Slack / …
         │                        │
         │  PDP: allow/deny/step-up per call
         │  broker: mints 5-min, audience-bound tokens
         │  audit: every decision hash-chained
```

- **The agent never holds a real secret.** It sees a placeholder
  (`oa_cred_demo_xxx`); the gateway injects the real token on
  egress, only for an allowed destination, and redacts it from the
  response.
- **Humans delegate, agents don't take.** A grant is a named
  permission set from a specific user to a specific agent, with an
  expiry. Effective permission is the intersection of user authority
  and agent capability; sub-agents narrow only.
- **High-impact calls need a human.** `email.send`, `money.spend`,
  `repo.delete` step up to an approvals inbox instead of executing.
- **Revocation is immediate and cascading** — grant, session,
  agent, or user — and propagates via signed SSF/CAEP signals,
  including provider-side token revocation.
- **Every decision is audited** in a hash-chained, verifiable log.

## 30-second picture

```sh
# 1. Run it (local mode, demo data seeded)
go build -o /tmp/aip-server ./cmd/server
AIP_DATA_DIR=/tmp/aip-data AIP_DEV_LOGIN=true \
  /tmp/aip-server --mode=local --addr=127.0.0.1:8080

# 2. Log in as the demo admin, exchange the demo grant
curl -s -c cookies.txt -H 'Content-Type: application/json' \
  -d '{"email":"admin@acme.example"}' http://127.0.0.1:8080/auth/dev-login
curl -s -b cookies.txt -H 'Content-Type: application/json' \
  -d '{"grant_id":"grt_demo","audience":"api.github.com","tool":"http.fetch","session_id":"ses_demo"}' \
  http://127.0.0.1:8080/v1/exchange
# → {"access_token":"demo_at_api.github.com_…","expires_in":300, …}
```

That token is a clearly-labelled demo token, good for 5 minutes,
bound to `api.github.com`. The full 10-minute path — including a
gateway call, a step-up, a revoke, and audit verification — is in
[docs/quickstart.md](docs/quickstart.md).

## Install options

| Option | Command | Notes |
|---|---|---|
| **Docker image** | `docker run -p 8080:8080 ghcr.io/tohyongcheng/agentic-identity-platform:1.5.0` | Published by the release workflow on tag push (multi-arch, cosign-signed). See [Releases](https://github.com/tohyongcheng/agentic-identity-platform/releases). |
| **Docker Compose** | `docker compose up` | Laptop or single server; Postgres + ClickStack included, optional Redis. See [Deploying with Docker Compose](docs/deployment-compose.md). |
| **Helm** | `helm install aip deploy/helm/agentic-identity-platform` | Kubernetes / BYOC, 2 replicas, PDB, probes. See [Deployment](docs/deployment.md). |
| **Laptop binary** | `go build -o /tmp/aipd ./cmd/aipd && /tmp/aipd serve --addr 127.0.0.1:8080` | Single binary, localhost only. See [Laptop](docs/laptop.md). |
| **Railway demo** | https://agentic-identity-platform-production.up.railway.app | **Demo only** — dev login, no Postgres, ephemeral data. See [Railway](docs/deployment-railway.md). |

Minimum production config: `AIP_MODE=server`,
`AIP_DEV_LOGIN=false`, `AIP_MASTER_KEY` (64 hex chars, from a
KMS-backed Secret), `AIP_SESSION_SECRET`, `DATABASE_URL`, OIDC.
Full reference: [docs/configuration.md](docs/configuration.md).

## Docs

Start at the [docs index](docs/index.md) — every doc, grouped by
what you are trying to do.

The developer docs also ship as a real docs site built with
[Cloudflare Nimbus](https://nimbus-docs.com/) and organised by
[Diátaxis](https://diataxis.fr/) — tutorials, how-to guides,
reference, and explanation — in [`docs-site/`](docs-site/):
`cd docs-site && npm install && npm run dev`. Every page ships
as Markdown, and the site is indexed in `/llms.txt`.

- **[Quickstart](docs/quickstart.md)** — 10 minutes, no prior context.
- **[First agent](docs/tutorials/first-agent.md)** and
  **[First OAuth grant](docs/tutorials/first-oauth-grant.md)** —
  end-to-end tutorials with real curl.
- **[Configuration](docs/configuration.md)** — every env var,
  checked against the code.
- **[API reference](docs/api.md)** — all 65 endpoints
  ([OpenAPI 3.1](openapi.yaml)).
- **[Architecture](docs/architecture.md)** — seven layers, one
  contract per layer.
- **[Security](docs/security.md)** — threat model, and what is not
  a security boundary. Read before deploying beyond a laptop.
- **[Enterprise readiness](docs/enterprise-readiness.md)** —
  pre-production checklist.

## What's new in v1.5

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

## What's new in v1.4

- **Shared/persisted DEK store** — per-team DEKs (wrapped under
  the master key) are persisted in Postgres (`dek_keys` table) when
  `DATABASE_URL` is set, so any replica can decrypt a refresh token
  sealed by another replica. Master rotation re-wraps persisted
  DEKs; shredding deletes them. A replica with the wrong master key
  fails closed. See `docs/secrets.md` and `docs/ha.md`.
- **v1.3:** shared rate limiter (Postgres/Redis) + shared
  revocation cache + cross-host attestation, live-tested with two
  brokers against one Postgres. See `docs/ha.md`.
- **v1.2:** Postgres quota reserve (exact ceilings across
  replicas), provider-side token revocation on revoke, IdP CAEP
  receivers (Entra/Okta/Google), Postgres idempotency store,
  `helm template`/`helm lint` in CI.
- **v1.1:** shared idempotency/quota stores, registry Postgres
  persistence, SSF outbox + persistent replay, SLSA/cosign release
  workflow, per-hop attestation.
- **v1.0:** HA fail-closed audit (per-tenant advisory lock),
  in-process TLS, per-team policy + quotas, API completeness
  (idempotency keys, cursor pagination, `aip` CLI), release
  engineering.
- Earlier history: [CHANGELOG.md](CHANGELOG.md).

## What works

- **API** — versioned REST, OpenAPI 3.1 (`openapi.yaml`, 65
  paths): `POST /v1/exchange` (RFC 8693-style), `POST /v1/mint`,
  `POST /v1/revoke`, tenants, teams, grants, connections,
  policies, agents, audit, sessions, revocations, permission-sets,
  tools. See `docs/api.md`.
- **Multi-tenancy with teams** — tenants, team workspaces, RBAC
  roles: Tenant Admin, SecOps, Team Admin, Agent Owner, User,
  Auditor.
- **IdP integration** — generic OIDC (Entra / Okta / Google) with
  discovery, PKCE and RS256 ID-token verification; SCIM 2.0
  provisioning with deprovisioning that cascades revocation.
  See `docs/idp.md`.
- **Real OAuth providers** — GitHub / Google / Slack behind the
  `broker.Provider` interface: PKCE S256 connect flow, refresh
  token encrypted into a Connection immediately, never returned,
  audience-based routing, loud failure when unconfigured.
  See `docs/oauth-providers.md`.
- **Credential broker** — refresh tokens envelope-encrypted
  (AES-256-GCM, per-tenant DEK, local KMS key), 5-minute access
  tokens, **never returns a refresh token**.
- **Policy + gateway** — per-call allow/deny/step-up, session call
  budget, allow-listed hosts; egress proxy injects the token for an
  allowed destination only and redacts it from responses. Step-up
  is a real workflow: 202 → approve/deny → resume exactly once;
  critical actions need two distinct approvers.
  See `docs/approvals.md`.
- **Rate limiting + DPoP proof tokens** — token-bucket ceilings
  per agent (60/min), grant (30/min) and destination (20/min),
  configurable per policy (narrow-only), breach = 429 +
  Retry-After. DPoP (RFC 9449, Ed25519) binds tokens to method/URL/
  access-token hash. See `docs/rate-limiting.md` and
  `docs/proof-tokens.md`.
- **Signed audit** — hash-chained append-only audit, verify
  endpoint, retention with anchor, SIEM export (file + webhook).
  See `docs/audit.md`.
- **SSF/CAEP revocation signals** — signed SETs, revocation cache,
  latency measurement against a 10s target, IdP CAEP receivers.
  See `docs/revocation.md`.
- **Sub-agent chain verification** — the broker verifies
  `act_chain` itself and mints with the intersection of every
  hop's live grants; per-tenant depth (default 3, max 10).
  See `docs/chain.md`.
- **Tool registry + description hash** — SHA-256 of name +
  description + input schema, verified before every call on
  REST/MCP/A2A; tampered or missing description refused.
  See `docs/tool-registry.md`.
- **Signed agent cards (A2A)** — Ed25519, revocation list,
  `/.well-known/agent-card.json`.
- **MCP / A2A gateway** — `POST /mcp` and `POST /a2a` route
  through the same PDP → broker → gateway path as REST, no bypass.
  See `docs/mcp-a2a.md`.
- **Sandbox adapters** — interface
  `Create/Destroy/Attest/InjectPlaceholder/RouteEgress/Observe`:
  `local` (dev stub, honestly labelled *not* a security boundary),
  `northflank`, Docker (live, v0.5), E2B, Daytona, Modal, Vercel,
  Cloudflare, Microsandbox (not live-tested — no credentials).
- **Secrets integration** — `SecretProvider` interface with free /
  open-source backends only: built-in local vault, Infisical MIT
  core (self-hosted), OpenBao (MPL), cloud secret managers via
  workload identity. The broker is the only reader; agents get
  placeholders only. See `docs/secrets.md`. No paid enterprise
  tier is needed to run the platform.
- **SPIRE / SVID attestation** — SPIFFE ID validation, dev-only
  `LocalAttestor`, and a real SPIRE Workload API gRPC client that
  fetches genuine X.509 SVIDs and fails closed when the agent is
  unreachable. See `docs/attestation.md`.
- **Observability** — OTEL traces, metrics, structured logs, with
  a hard redaction rule (no secrets in spans). See
  `docs/observability.md`.
- **UI** — single UI, two views: **Platform controls** (tenants,
  policies, registry, audit, revocation centre) and **User
  controls** (my grants, my consents, connected accounts,
  per-agent permissions, my activity). Same API/UI locally and
  against a team server.
- **Laptop mode** — single binary `aipd`, localhost-only, OS
  keychain where available, encrypted local vault; see
  `docs/laptop.md`.

## What is stubbed / not yet built

See [Enterprise readiness](docs/enterprise-readiness.md) and
[Roadmap](docs/roadmap.md) for the full list. The short version:

| Item | Status in v1.4 |
|---|---|
| Live multi-replica Kubernetes test | Not run (no cluster in the dev VM); cross-replica data paths live-tested with two brokers against one Postgres. |
| Full Cedar engine | Not on main — the unmerged `v1.5-k8s-cedar` branch has it; main's `AIP_PDP=cedar` is the Cedar-compatible subset. |
| Live SPIRE agent test | Client tested against stubs only; JWT-SVIDs not wired. |
| Live cloud-adapter API calls | Adapters written, not live-tested (no credentials); Docker adapter is live. |
| `POST /v1/agents` | Implemented — create an agent in your tenant (name unique per tenant; Tenant Admin / SecOps / Team Admin / Agent Owner for self). |
| Helm `DATABASE_URL` wiring | The chart's values comment claims it is injected, but the Deployment template on main does not set `DATABASE_URL` — set it via `env` / an existing Secret yourself. (Fixed on the unmerged `v1.5-k8s-cedar` branch.) |
| Docker Compose up in the dev VM | `docker compose config` validates; `docker compose up` cannot run there (runc `setns` denied) — see `docs/deployment.md`. |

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

## Repo layout

```
cmd/server          API + UI server (server and local modes)
cmd/aipd            laptop local daemon (thin wrapper, localhost only)
cmd/aip             CLI (login|health|exchange|mint|revoke|list|get-session)
internal/store      Store interface + in-memory DB + Postgres store (pgx)
internal/attest     SPIFFE ID validation + Attestor interface (local / real SPIRE gRPC client) + SVID rotation cache
internal/signals    SSF/CAEP revocation signals (signed SETs, hub, revocation cache, latency stats)
internal/policy     built-in PDP + OPA client + Cedar-subset PDP
internal/vault      AES-256-GCM envelope encryption
internal/broker     RFC 8693 exchange, machine-secret leases, cascading revoke
internal/gateway    egress proxy: inject token, redact response
internal/adapters   sandbox runtime contract + local + Northflank + Docker + cloud adapters
internal/auth       OIDC (generic) + HMAC session cookies + RBAC
internal/localkeychain  laptop key storage (Keychain / Secret Service / file)
internal/api        REST handlers + RBAC
internal/web        server-rendered UI (same API/UI local or server)
skills/verify     pstack-style verification skill + feature map
scripts/verify.sh verification harness (real server, real HTTP, evidence)
verification/evidence/  harness evidence (git-ignored, per-run)
deploy/helm         Helm chart
docs/               documentation index: docs/index.md
```

## Contributing, security, governance

- `CONTRIBUTING.md` — how to contribute, DCO sign-off required on every commit.
- `SECURITY.md` — how to report vulnerabilities.
- `CODE_OF_CONDUCT.md`, `GOVERNANCE.md` — maintainer model, RFC/ADR process.
- All commits must include `Signed-off-by: <name> <email>` (DCO).

## Licence

Apache License 2.0 — see `LICENSE`.
