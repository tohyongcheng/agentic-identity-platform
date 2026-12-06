# Deploying the AIP broker + gateway on Northflank (BYOC)

> Status: deployment guide for the Omnigent minimal slice
> (docs/omnigent-slice.md). The image and env vars are real; the
> Northflank-side steps are the standard Northflank flow (combined
> service built from a Git repository + Dockerfile, secret groups,
> Postgres addon, health-check path) — no live Northflank run has
> happened in this VM, because no Northflank account or cluster is
> reachable from here. The first real deploy is the test of this
> guide.

Northflank does not run `docker-compose.yml`. You add the pieces one
by one: a Postgres addon, an `aip` service built from this repo's
root `Dockerfile`, and a `token-socket` service from the same image
with an overridden entrypoint. The server honours `$PORT`
(`cmd/server/main.go`, `resolveAddr`), so Northflank's assigned port
just works.

## Services

### 1. Postgres addon

Create a Postgres addon in the Northflank project first. Note the
internal connection string — the api service reads it as
`DATABASE_URL`. Postgres is the shared store: without it, every
replica runs the in-memory/file store and none of the shared-state
guarantees (idempotency, quotas, rate limits, revocation cache,
DEKs) hold.

### 2. `aip` service (broker + gateway + PDP + audit)

- **Type:** Combined service → Build & deploy from Git repository.
- **Repository:** `tohyongcheng/agentic-identity-platform`, branch
  `main` (or a release tag, e.g. `v1.5.0` — pin a tag for
  production, not `main`).
- **Build:** Dockerfile, build context `/`, path `/Dockerfile`
  (auto-detected — the repo root has one). The image contains
  `server`, `aip`, `aipd`, and `token-socket`.
- **Port:** HTTP `8080` (the server listens on `$PORT`; Northflank
  sets it). Expose it publicly: the GitHub OAuth flow needs a
  browser-reachable redirect URI
  (`https://<your-service>.code.run/auth/oauth/callback`), and the
  UI lives on the same service. Northflank terminates TLS.
- **Health check:** HTTP `GET /healthz` on port `8080`.
- **Instances:** 1 to start; 2 once you want HA (the Helm chart's
  PDB/probes cover the same shape — see `deploy/helm/`).
- **Volume:** attach a small persistent volume at `/app/data`
  (`AIP_DATA_DIR`). With Postgres set, the database is the source of
  truth; the volume holds local file state only.

### 3. `token-socket` service (Omnigent credential-broker socket)

Same repository and image as `aip`, as a second service — **not**
inside a sandbox, and **not** in the broker container. It runs next
to the Omnigent server (the trusted parent) and serves one grant's
tokens at `GET /token` on a per-session Unix socket.

- **Entrypoint override:** `/app/token-socket` (Northflank: custom
  entrypoint + custom command on the service).
- **Command:** `--socket /run/aip/<session>/broker.sock --broker-url
  http://<aip-internal-host>:8080 --grant-id <grant> --agent-id
  <agent> --session-id <session> --audience api.github.com`
  — one service (or one job) per Omnigent session, because the
  socket is bound to one grant/audience. The socket path must be on
  a volume shared with the Omnigent server process (a per-session
  directory, `0700`, socket file `0600`).
- **Port:** none. The service speaks only the Unix socket; it must
  not be publicly exposed.
- **Health check:** none over HTTP — if the socket file disappears,
  the Omnigent parent fails the credential resolution loudly
  (never a stale token).

In practice the Omnigent server starts one `token-socket` per
session when it provisions the session and kills it when the session
ends. Until that lifecycle hook exists, start it by hand per session
(see docs/omnigent-slice.md §5) and kill it on session end — a
socket left running after its session ends is a live token source
for a dead session.

## Environment variables (secret groups, never in the image)

Create one secret group (e.g. `aip-runtime`) and link it to both
services. Nothing below is baked into the image; the image holds
only code.

| Variable | Service | Value / notes |
|---|---|---|
| `DATABASE_URL` | `aip` | Postgres addon internal URI. |
| `AIP_MODE` | `aip` | `server`. |
| `AIP_MASTER_KEY` | `aip` | 64 hex chars (`openssl rand -hex 32`). Wraps per-team DEKs. Rotate via `POST /v1/keys/rotate`, never by editing this. |
| `AIP_SESSION_SECRET` | `aip` | Long random string for login sessions. |
| `AIP_GATEWAY_KEY` | `aip`, `token-socket` | Long random string. The broker requires it on `POST /v1/exchange`; the socket presents it. **The same value on both services.** |
| `AIP_DATA_DIR` | `aip` | `/app/data` (the attached volume). |
| `AIP_DEV_LOGIN` | `aip` | **Do not set** (or `false`). Dev login is demo-only. |
| `AIP_GITHUB_CLIENT_ID` / `AIP_GITHUB_CLIENT_SECRET` | `aip` | GitHub OAuth app credentials (see below). |
| `AIP_OAUTH_REDIRECT_URL` | `aip` | `https://<your-service>.code.run/auth/oauth/callback` — must match the GitHub OAuth app's callback URL exactly. |
| `AIP_BROKER_URL` | `token-socket` | Internal broker URL, e.g. `http://aip:8080`. Use the private service hostname, never the public one, when both are in the same project. |
| `AIP_TOKEN_SOCKET` | `token-socket` | Socket path, e.g. `/run/aip/<session>/broker.sock`. |
| `AIP_TOKEN_GRANT_ID` / `AIP_TOKEN_AGENT_ID` / `AIP_TOKEN_SESSION_ID` | `token-socket` | Per-session; set per service instance (or pass as command flags). |
| `AIP_TOKEN_AUDIENCE` | `token-socket` | `api.github.com` for the GitHub slice. |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | `aip` | Optional. ClickStack collector, e.g. `http://clickstack:4318`. OTEL is disabled by default with no endpoint set. |
| `OTEL_EXPORTER_OTLP_HEADERS` | `aip` | Optional. `authorization=<clickstack-key>` when a collector is set. |

## GitHub OAuth app (one-time, ~5 minutes)

1. GitHub → Settings → Developer settings → OAuth Apps → New OAuth
   App. Homepage URL: your Northflank service URL. Authorization
   callback URL: `https://<your-service>.code.run/auth/oauth/callback`
   (exactly `AIP_OAUTH_REDIRECT_URL`).
2. Copy the Client ID and generate a Client Secret. Put both in the
   `aip-runtime` secret group — never in the repo, never in the
   image, never in chat.
3. Scopes requested by the provider code
   (`internal/oauthproviders`, `NewGitHub`): `repo:read`,
   `read:user`. Narrow them in the OAuth app if you need less; the
   broker will fail loudly if the grant asks for more than the
   connection holds.
4. Restart/redeploy the `aip` service so it picks up the new secret
   group values (the provider registers only when both ID and secret
   are set — otherwise `POST /v1/exchange` for a GitHub audience
   fails with "oauth provider github not configured", never a silent
   demo token).

## Verify the deploy

```sh
BASE=https://<your-service>.code.run
curl -s $BASE/healthz
# {"mode":"server","status":"ok","version":"1.5.0",...}

# Log in via the UI ($BASE/ui), connect GitHub
# (GET /auth/connect?provider=github), create a grant for
# api.github.com, then exchange (with AIP_GATEWAY_KEY):
curl -s -X POST $BASE/v1/exchange \
  -H "X-AIP-Gateway-Key: $AIP_GATEWAY_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"grant_id":"<grant>","agent_id":"<agent>","session_id":"<session>",
       "audience":"api.github.com","requested_permission_set":"Read GitHub",
       "tool":"http.fetch"}'
# 200 {"access_token":"gho_...","expires_in":300,...}
# A demo_at_... token here means no GitHub connection backs the
# grant — stop and check the connection, do not ship it.
```

Then follow docs/omnigent-slice.md §5 for the Omnigent side
(token-socket + `credential_proxy` config) and the end-to-end proof.

## What this guide does NOT cover

- **Live Northflank adapter** (`POST /v1/sandbox/create` with
  `adapter: "northflank"`): the adapter is still a stub — it
  records the session and returns the configured egress proxy URL,
  it does not create Northflank workloads. Provisioning sandboxes
  stays Omnigent's job; AIP only brokers credentials for them.
- **Egress enforcement on Northflank**: the bypass cases (direct
  IP, DNS, IPv6) are unverified against a real cluster. Until they
  are verified, do not claim the provider egress proxy is the only
  egress path — the AIP gateway is the credentialed path, and the
  sandbox network policy must allow only the gateway + Omnigent
  server.
- **HA**: one `aip` replica is the starting point. Two replicas
  share state through Postgres (idempotency, quotas, rate limits,
  revocation cache, DEKs) — the replica-kill test proves the data
  path; the Northflank multi-replica rollout itself is untested.
