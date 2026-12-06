# Deploying on Railway (demo / test)

Railway is the recommended way to put up a public demo of the
Agentic Identity Platform so people can test it. It is the only
option of the four evaluated (Railway / Render / Fly.io /
Cloudflare) that is free with **no credit card** and runs a Go
server as-is: Railway builds the repo's `Dockerfile`, sets `$PORT`,
and the server honours it (see `resolveAddr` in
`cmd/server/main.go`).

Free-plan facts (checked Dec 2026, verify on
[railway.com/pricing](https://railway.com/pricing) before relying
on them — they change):

- **Free plan:** $0/month, **$1 of usage credit every month**,
  no card required, does not expire. New accounts also get a
  one-time **$5 trial for 30 days**; when it ends the project
  reverts to the Free plan.
- **Limits on Free:** 1 project, 3 services, 1 replica, 1 vCPU /
  0.5 GB RAM per service, 0.5 GB volume storage, 3-day logs,
  no custom domain.
- **Sleep:** free services sleep after **5–10 minutes idle**;
  the next request wakes them (a few seconds). This is a demo
  limitation, not a bug.
- **Credit is a floor, not a cap:** if the $1 runs out, services
  stop until the next billing cycle. A quiet demo fits in $1;
  a busy one will not.

## Deploy in 5 steps

### 1. Create a Railway account

Sign up at [railway.app](https://railway.app) (GitHub sign-in
is easiest — it also unlocks full outbound network access).
No card is needed for the Free plan.

### 2. Create the project from GitHub

- **New Project → Deploy from GitHub repo** →
  `tohyongcheng/agentic-identity-platform`.
- Railway detects the `Dockerfile` and the `railway.toml` in the
  repo root, builds the image, and deploys. The first deploy
  takes a few minutes (Go build); later pushes auto-deploy.
- The service gets a public URL like
  `https://<service>.up.railway.app` — open `/ui` on it.

### 3. Add Postgres (optional, recommended for a shared demo)

- In the project canvas: **+ New → Database → PostgreSQL**.
- Railway injects `DATABASE_URL` into the API service
  automatically (add it as a reference variable if it does not
  appear). The server switches to the Postgres store when
  `DATABASE_URL` is set (see `docs/postgres.md`).
- **Without Postgres** the demo still works: the server uses
  the in-memory + JSON file store under `AIP_DATA_DIR`. That
  store is ephemeral unless you add a volume (step 4) — data
  resets on redeploy.

### 4. Attach a volume (only if you skip Postgres)

- Service → **Settings → Volumes → Add Volume**, mount path
  **`/app/data`**.
- Set `AIP_DATA_DIR=/app/data` (see env table below).
- Do **not** add a `VOLUME` instruction to the `Dockerfile` —
  Railway's builder rejects it. The volume must be attached
  in the dashboard; `railway.toml` cannot create it.
- Free-plan volume storage is 0.5 GB. The file store is small
  (tens of KB for a demo), so that is plenty.

### 5. Set the environment variables

Service → **Variables**. Required for a demo:

| Variable | Value | Notes |
|---|---|---|
| `AIP_MODE` | `server` | Team-server mode (default). |
| `AIP_DATA_DIR` | `/app/data` | File-store path; must match the volume mount if one is attached. |
| `AIP_MASTER_KEY` | 64 hex chars (32 bytes) | **Generate it, never commit it:** `openssl rand -hex 32`. Without it the server starts with an ephemeral dev key and vault data is lost on restart. |
| `AIP_SESSION_SECRET` | any long random string | Signs UI sessions. Generate: `openssl rand -hex 32`. |
| `AIP_DEV_LOGIN` | `true` | **Demo only.** Enables the dev login (admin@acme.example) so testers can sign in without an IdP. |

Optional, for a real (non-demo) deployment:

| Variable | Value |
|---|---|
| `AIP_DEV_LOGIN` | `false` — and set the OIDC vars below. Dev login must be off for any shared deployment that is not a throwaway demo. |
| `AIP_OIDC_ISSUER` / `AIP_OIDC_CLIENT_ID` / `AIP_OIDC_CLIENT_SECRET` | Entra / Okta / Google issuer (see `docs/idp.md`). Set `AIP_OIDC_REDIRECT_URL` to `https://<your-railway-domain>/auth/callback`. |
| `AIP_GITHUB_CLIENT_ID` / `AIP_GITHUB_CLIENT_SECRET` (same for `AIP_GOOGLE_*`, `AIP_SLACK_*`) | Real OAuth providers (see `docs/oauth-providers.md`). Set `AIP_OAUTH_REDIRECT_URL` to `https://<your-railway-domain>/auth/oauth/callback`. |
| `AIP_SCIM_TOKEN` / `AIP_SCIM_TENANT_ID` | SCIM 2.0 (see `docs/idp.md`). |
| `DATABASE_URL` | Auto-injected by the Railway Postgres service; set manually only if the reference variable is missing. |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | OTLP/HTTP collector, e.g. a ClickStack or hosted Tempo endpoint. Leave unset for no-op telemetry (see `docs/observability.md`). |
| `AIP_DPOP_KEY` | Base64 32-byte Ed25519 seed for stable DPoP proofs across restarts (see `docs/proof-tokens.md`). Without it proofs use an ephemeral per-process keypair. |

Do **not** set `PORT` yourself — Railway sets it, and the
server reads it. Do **not** set `AIP_ADDR` unless you want to
override the port (it wins over `$PORT`).

## What testers get

- **UI:** `https://<service>.up.railway.app/ui` — dev-login as
  `admin@acme.example` (demo), then explore tenants, grants,
  approvals, audit, and the demo exchange / gateway tabs.
- **API:** `https://<service>.up.railway.app/healthz` should
  return 200 with the version and observability block.
- **OpenAPI:** `/openapi.yaml` on the same host.

## What was NOT tested

- **No live Railway deploy was run for this doc.** There is no
  Railway account in this VM, and the `Dockerfile` was not
  built here (no Docker in this VM). The `railway.toml` schema
  (`[build] builder = "DOCKERFILE"`, `[deploy]
  healthcheckPath / restartPolicyType`) was verified against
  Railway's published config reference and third-party
  deployments; the first real deploy is the test — if
  Railway rejects a field, the deploy log will say which, and
  the fix is a one-line `railway.toml` change.
- The `$PORT` handling **was** tested locally (see
  `cmd/server/main_test.go` and the smoke test below).

## Verify the $PORT handling locally

```sh
# Build and run exactly as Railway would (no AIP_ADDR set):
GOTOOLCHAIN=local go build -o /tmp/aip-server ./cmd/server
AIP_MODE=server AIP_DEV_LOGIN=true PORT=18086 /tmp/aip-server &
curl -s http://127.0.0.1:18086/healthz   # 200, version + observability block
kill %1
```

## Free-plan limits to warn testers about

- First request after 5–10 min idle wakes a sleeping service —
  expect a few seconds' delay.
- Demo data is ephemeral unless Postgres or a volume is
  attached (step 3/4).
- No custom domain on Free; the `*.up.railway.app` URL is the
  public address.
- Do not use a Free demo for real secrets or real user data:
  `AIP_DEV_LOGIN=true` lets anyone sign in as the demo admin,
  and the demo grant is seeded on first run.
