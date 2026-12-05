# Agentic Identity Platform

> **v0.1.0 — first working version.** Self-hosted, provider-agnostic agentic identity security: workload identity, human delegation, a credential broker, per-call policy and a gateway that injects credentials — so a rogue agent never holds a long-lived secret.

Apache 2.0 · Go (stdlib only) · No Kubernetes required · Runs on a laptop or in BYOC.

Based on the architecture spec in `docs/architecture.md` (v1.1, 33 pages): seven layers, one contract per layer, pluggable sandbox runtimes.

## What works in v0.1

- **API** — versioned REST, OpenAPI 3.1 (`openapi.yaml`): `POST /v1/exchange` (RFC 8693-style), `POST /v1/mint`, `POST /v1/revoke`, tenants, teams, grants, connections, policies, agents, audit.
- **Multi-tenancy with teams** — tenants, team workspaces, RBAC roles: Tenant Admin, SecOps, Team Admin, Agent Owner, User, Auditor.
- **IdP integration** — generic OIDC (Entra / Okta / Google as configurable providers) with discovery, PKCE and RS256 ID-token verification; local dev login for testing. **SCIM is NOT implemented in v0.1** — `/scim/v2/Users` returns 501 honestly; see `docs/idp.md`.
- **Credential broker** — refresh tokens envelope-encrypted (AES-256-GCM, per-tenant DEK, local KMS key), mint short-lived (5 min) access tokens, **never returns a refresh token**. Demo provider mints clearly-labelled `demo_at_…` tokens; no real provider is connected in v0.1.
- **Policy + gateway** — per-call allow/deny/step-up (high-impact tools need human approval), session call budget, allow-listed hosts; egress proxy injects the token for an allowed destination only and redacts it from responses.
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

## What is stubbed / not yet built

| Item | Status in v0.1 |
|---|---|
| Real OAuth providers (GitHub/Google/Slack) | Interface only; demo provider mints `demo_at_…` |
| SCIM provisioning | 501 stub + design doc |
| Postgres store | File store (JSON, 0600); Postgres in compose is for v0.2 |
| SPIRE / SPIFFE SVIDs | SPIFFE IDs are modelled as strings; real attestation is v0.2 |
| OPA/Cedar policy engine | Built-in rule engine with AuthZEN-shaped decisions |
| E2B/Daytona/Modal/Vercel/Cloudflare/Microsandbox adapters | Interface defined; adapters not yet written |
| Live Northflank API calls | Adapter records session + returns egress proxy URL; API calls are v0.2 |
| Audit sync to team server (local mode) | Queued design in `docs/laptop.md`; not yet implemented |
| Secure Enclave / TPM-backed keys | Keychain / Secret Service where available; v0.1 reports the actual backend honestly |
| Rate limiting / abuse controls | Not implemented in v0.1 — see `docs/enterprise-readiness.md` |
| Master-key / DEK rotation (built-in vault) | Not implemented — rotate at the secret level instead (implemented in `internal/secrets`) |
| Docker Compose | **Not tested — Docker is not installed in this VM**; run it on a machine with Docker before relying on it |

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
