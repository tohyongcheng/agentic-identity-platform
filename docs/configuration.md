# Configuration — complete env-var reference

Checked against `cmd/server/main.go` (v1.4.0). Every `AIP_*` variable
the server reads is listed here, with its default and whether it is
required. Variables the server does not read are not listed — if you
set one and nothing happens, check the spelling against this page.

Flags mirror the main ones: `--mode`, `--addr`, `--data-dir`,
`--tls-cert`, `--tls-key`. A flag wins over the matching env var.

## Core

| Variable | Default | Required? | Notes |
|---|---|---|---|
| `AIP_MODE` | `server` | No | `server` (team server / BYOC, binds `:8080`) or `local` (laptop, binds `127.0.0.1:8080` only). See [Laptop](laptop.md). |
| `AIP_ADDR` | — | No | Listen address. Wins over `$PORT`. |
| `PORT` | `8080` | No | Honoured when `AIP_ADDR` is unset (Railway / PaaS). Non-numeric values fall back to 8080. |
| `AIP_DATA_DIR` | `./data` (server), `~/.aip/data` (local) | No | State file, vault data, sandbox dirs. Created `0700`. |
| `DATABASE_URL` | — (file store) | No, yes for HA | Postgres DSN, e.g. `postgres://aip:…@postgres:5432/aip`. When set, the server uses the Postgres store (shared idempotency, quotas, registry, SSF outbox, rate limiter, revocation cache, DEKs). Without it, the in-memory + JSON file store is used and shared state is per-process. See [Postgres](postgres.md). |
| `AIP_MASTER_KEY` | ephemeral dev key | **Yes in production** | 64 hex chars (32 bytes), e.g. `openssl rand -hex 32`. Wraps per-tenant DEKs. If unset in server mode the server still starts with an ephemeral key and logs a warning — data sealed under it is lost on restart. In production, source it from a KMS-backed Secret, never from a committed file. |
| `AIP_SESSION_SECRET` | — | **Yes in production** | HMAC secret for session cookies. Generate a long random value. |
| `AIP_DEV_LOGIN` | `true` in local mode | No | `true` enables `POST /auth/dev-login` (log in as any seeded user, no password). **Demo/evaluation only — set `false` on any shared deployment** and use OIDC. |
| `AIP_GATEWAY_KEY` | — | No | Shared secret for gateway auth when `gatewayAuthStrict` applies. |
| `AIP_TLS_CERT` / `AIP_TLS_KEY` | — (plain HTTP) | No | In-process TLS, min TLS 1.2. Set exactly one and the server fails loudly at startup. See [TLS](tls.md). |

## Identity — IdP login (OIDC) and SCIM

| Variable | Default | Notes |
|---|---|---|
| `AIP_OIDC_ISSUER` | — | e.g. `https://login.microsoftonline.com/<tenant>/v2.0` (Entra), `https://<domain>.okta.com`, `https://accounts.google.com`. Setting it enables OIDC login. |
| `AIP_OIDC_CLIENT_ID` / `AIP_OIDC_CLIENT_SECRET` | — | OIDC client credentials. |
| `AIP_OIDC_REDIRECT_URL` | — | Must match the redirect registered at the IdP, e.g. `http://localhost:8080/auth/callback`. |
| `AIP_SCIM_TOKEN` | — | Bearer token the IdP presents to `/scim/v2/*`. Without it (and `AIP_SCIM_TENANT_ID`) SCIM returns 503. |
| `AIP_SCIM_TENANT_ID` | — | Tenant the IdP provisions users into. |

See [IdP](idp.md).

## Identity — user OAuth providers (broker)

| Variable | Default | Notes |
|---|---|---|
| `AIP_OAUTH_REDIRECT_URL` | — | e.g. `http://localhost:8080/auth/oauth/callback`. Must match the callback registered in each provider's OAuth app. |
| `AIP_GITHUB_CLIENT_ID` / `AIP_GITHUB_CLIENT_SECRET` | — | GitHub OAuth app. |
| `AIP_GOOGLE_CLIENT_ID` / `AIP_GOOGLE_CLIENT_SECRET` | — | Google OAuth client (`access_type=offline` + `prompt=consent` so a refresh token is issued). |
| `AIP_SLACK_CLIENT_ID` / `AIP_SLACK_CLIENT_SECRET` | — | Slack app. |

A provider is registered only when both its ID and secret are set.
An unconfigured provider is never silently replaced by the demo
provider — exchange fails loudly with
`oauth provider <name> not configured`. See [OAuth providers](oauth-providers.md).

## Policy (PDP)

| Variable | Default | Notes |
|---|---|---|
| `AIP_PDP` | `builtin` | `builtin` (default) \| `opa` \| `cedar` (Cedar-compatible subset). All fail closed. See [PDP](pdp.md). |
| `AIP_OPA_URL` | — | OPA server URL, used when `AIP_PDP=opa`. |
| `AIP_CEDAR_POLICIES` | — | Path to a `.cedar` policy file, used when `AIP_PDP=cedar`. |

## Attestation

| Variable | Default | Notes |
|---|---|---|
| `AIP_ATTESTOR` | — (none) | `local` (dev only) \| `spire` (real SPIRE Workload API gRPC client). |
| `SPIRE_AGENT_SOCKET` | — | SPIRE agent socket path. |
| `AIP_REMOTE_ATTESTOR` | — | `spire-server` \| `http-peer` (cross-host per-hop attestation, v1.3). |
| `AIP_ATTEST_PEER_TOKEN` | — | Bearer token for `POST /v1/attest/remote` peer attestation. |

See [Attestation](attestation.md).

## Proof tokens (DPoP)

| Variable | Default | Notes |
|---|---|---|
| `AIP_DPOP_KEY` | ephemeral per process | Base64 32-byte Ed25519 seed. Without it, DPoP keys do not survive a restart. |
| `AIP_PROOF_ENFORCE` | `false` | `true` = require a DPoP proof on every exchange. |

See [Proof tokens](proof-tokens.md).

## Secrets providers

| Variable | Default | Notes |
|---|---|---|
| `AIP_SECRET_PROVIDER` | `local` | `local` \| `infisical` \| `openbao` \| `cloud-aws` \| `cloud-gcp` \| `cloud-azure`. Only the broker ever reads the provider. |
| `AIP_INFISICAL_URL` / `AIP_INFISICAL_TOKEN` / `AIP_INFISICAL_PROJECT_ID` / `AIP_INFISICAL_ENV` | — | Infisical MIT core (self-hosted). Advanced paid dynamic secrets are not used. |
| `AIP_OPENBAO_ADDR` / `AIP_OPENBAO_TOKEN` / `AIP_OPENBAO_NAMESPACE` / `AIP_OPENBAO_DYNAMIC_MOUNT` | — | OpenBao (KV v2 + dynamic secrets). |

See [Secrets](secrets.md).

## Rate limiting (shared)

| Variable | Default | Notes |
|---|---|---|
| `AIP_RATE_LIMIT_STORE` | `memory` in local mode; `postgres` when `DATABASE_URL` is set in server mode | `memory` \| `postgres` \| `redis`. `postgres` without `DATABASE_URL` is a startup fatal; unknown values are a startup fatal. Backends fail closed on error. |
| `AIP_REDIS_ADDR` | `127.0.0.1:6379` | Redis address for `AIP_RATE_LIMIT_STORE=redis`. |

See [Rate limiting](rate-limiting.md).

## Revocation signals (SSF/CAEP)

| Variable | Default | Notes |
|---|---|---|
| `AIP_SSF_SECRET` | — | HMAC secret for signing outbound SETs. Without it, the receiver refuses everything. |
| `AIP_SSF_RECEIVERS` | — | Comma-separated URLs to transmit revocation signals to. |
| `AIP_CAEP_ENTRA_TENANT` / `AIP_CAEP_OKTA_DOMAIN` | — | IdP CAEP receiver profiles (Entra / Okta). |
| `AIP_CAEP_GOOGLE_ENABLED` | `false` | `true` enables the Google RISC profile. |
| `AIP_CAEP_<PROVIDER>_ISSUER` / `_JWKS_URL` / `_AUDIENCE` | — | Per-profile overrides for issuer, JWKS URL, audience. |

See [Revocation](revocation.md).

## Audit

| Variable | Default | Notes |
|---|---|---|
| `AIP_SIEM_FILE` | — | JSONL file sink for audit export (0600). |
| `AIP_SIEM_WEBHOOK_URL` / `AIP_SIEM_WEBHOOK_TOKEN` | — | Webhook sink (Bearer token, retries once on 5xx/network, never on 4xx). Export is best-effort — a dead sink never blocks a call. |
| `AIP_TEAM_SERVER` / `AIP_TEAM_SERVER_TOKEN` | — | Local-mode audit sync destination. |
| `AIP_SYNC_TOKEN` | — | Token the team server requires for `POST /v1/audit/sync`. |

See [Audit](audit.md) and [Audit sync](audit-sync.md).

## Sandbox adapters

| Variable | Default | Notes |
|---|---|---|
| `NORTHFLANK_API_URL` / `NORTHFLANK_API_TOKEN` / `NORTHFLANK_EGRESS_PROXY_URL` | — | Northflank BYOC adapter. |
| `E2B_API_KEY` | — | E2B adapter. |
| `DAYTONA_API_KEY` / `DAYTONA_OUTBOUND_PROXY_URL` | — | Daytona adapter. |
| `AIP_DOCKER_SOCKET` / `AIP_DOCKER_IMAGE` / `AIP_DOCKER_NETWORK` / `AIP_DOCKER_CMD` / `AIP_DOCKER_READONLY` | — | Docker adapter (live, v0.5). |

Adapters return a clear "not configured" error without credentials;
no live API call is claimed for unconfigured adapters. See
[Adapters](adapters/docker.md).

## Observability (OTEL)

Standard OTEL env vars, plus one local fallback. Disabled by default
(no-op exporter) when no endpoint is set.

| Variable | Default | Notes |
|---|---|---|
| `OTEL_EXPORTER_OTLP_ENDPOINT` | — (disabled) | e.g. `localhost:4318`. Setting it enables export. |
| `OTEL_EXPORTER_OTLP_INSECURE` | `false` | `true` for a local collector without TLS. |
| `OTEL_SERVICE_NAME` | `agentic-identity-platform` | |
| `OTEL_TRACES_SAMPLER` | `parentbased_always_on` | |
| `OTEL_TRACES_SAMPLER_ARG` | — | Ratio in [0,1] for `traceidratio`. |
| `OTEL_EXPORTER_OTLP_HEADERS` | — | Headers sent to the OTLP endpoint. |
| `OTEL_SDK_DISABLED` | `false` | `true` disables the SDK entirely. |
| `AIP_OTEL_STDOUT` | `false` | `true` prints spans to stdout (local debugging). |

OTEL SDK is pinned to v1.37.0 / Go 1.24; run `go mod tidy` with
`GOTOOLCHAIN=local`. Secrets are never span attributes — see
[Observability](observability.md).

## Signed agent cards

| Variable | Default | Notes |
|---|---|---|
| `AIP_CARD_SIGNING_KEY` | ephemeral per process | Base64 32-byte Ed25519 seed. Without it, cards do not survive a restart. |

See [Tool registry](tool-registry.md).

## Production checklist (minimum)

```sh
AIP_MODE=server
AIP_DEV_LOGIN=false
AIP_MASTER_KEY=<64 hex chars, from a KMS-backed Secret>
AIP_SESSION_SECRET=<long random value>
DATABASE_URL=<postgres DSN>          # shared state across replicas
AIP_OIDC_ISSUER=<your IdP>           # real login, not dev login
AIP_TLS_CERT=/…/tls.crt AIP_TLS_KEY=/…/tls.key   # or TLS at the ingress
```

Then read [Security](security.md) and
[Enterprise readiness](enterprise-readiness.md) before exposing the
server beyond localhost.
