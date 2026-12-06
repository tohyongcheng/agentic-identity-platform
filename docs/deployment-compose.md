# Deploying with Docker Compose

The self-serve way to run the Agentic Identity Platform on a laptop
or a single server — no Kubernetes, no Go toolchain. You get the
api server, Postgres (the server-mode store), and ClickStack (OTEL
traces, metrics and logs), plus an optional Redis for the shared rate limiter.

## Prerequisites

- Docker with the Compose plugin (`docker compose version` prints
  v2.x). Docker Desktop includes it; on Linux install
  `docker-compose-plugin`.
- `curl` for the checks below. Nothing else.

## Step 1 — start it

```sh
git clone https://github.com/tohyongcheng/agentic-identity-platform
cd agentic-identity-platform

docker compose up -d
```

This pulls the published image
`ghcr.io/tohyongcheng/agentic-identity-platform:1.5.0` (multi-arch
amd64/arm64, cosign-signed, SBOM + SLSA provenance on the
[Releases](https://github.com/tohyongcheng/agentic-identity-platform/releases)
page) and starts api + postgres + clickstack. It takes about two minutes
the first time (mostly the Postgres image). Check it is healthy:

```sh
docker compose ps
# api should show (healthy) once /healthz answers 200.
curl -s http://localhost:8080/healthz
# {"mode":"server","status":"ok","version":"1.5.0", ...}
```

Open http://localhost:8080/ui. Dev login is **on by default** in
this file (`AIP_DEV_LOGIN=true`) so you can try it immediately: log
in as `admin@acme.example` (any seeded user, no password). **Demo
only** — see the production checklist below before exposing this
to anyone else.

### Observability: mint the ClickStack API key

`docker compose up` also starts ClickStack (HyperDX UI on
http://localhost:8081, OTLP on 4318, ClickHouse on 8123) and the
api already points at it — but the collector only starts its
OTLP receivers once a team exists, and ingestion is refused
without an API key, so do this once:

1. Open http://localhost:8081 and create the first account
   (this creates the first team).
2. In the HyperDX UI, create a team API key under
   **Team Settings → API Keys** and copy it (shown once).
3. Restart the api with the key as a header (never commit it):
   ```sh
   OTEL_EXPORTER_OTLP_HEADERS="authorization=<key>" docker compose up -d api
   ```
   Or put it in a `.env` file next to `docker-compose.yml`
   (`OTEL_EXPORTER_OTLP_HEADERS=authorization=<key>`).

Until the key is set, the api still runs — OTEL exports are
refused by the collector and nothing appears in the UI. Full
detail, including querying ClickHouse directly, is in
[Observability](observability.md).

Pin a version: `AIP_IMAGE_TAG=latest docker compose up -d` pulls
`:latest`, but never use `:latest` for a deployment you want to
reproduce — pin `1.5.0` (the default) or a newer tagged release.

## Step 2 — first exchange and gateway call

```sh
# Log in as the demo admin (dev login only — see the warning above).
curl -s -c cookies.txt -H 'Content-Type: application/json' \
  -d '{"email":"admin@acme.example"}' \
  http://localhost:8080/auth/dev-login

# Exchange the demo grant for a 5-minute token bound to api.github.com.
curl -s -b cookies.txt -H 'Content-Type: application/json' \
  -d '{"grant_id":"grt_demo","audience":"api.github.com","tool":"http.fetch","session_id":"ses_demo"}' \
  http://localhost:8080/v1/exchange
# → {"access_token":"demo_at_api.github.com_…","expires_in":300, …}

# Verify the audit chain is intact.
curl -s -b cookies.txt 'http://localhost:8080/v1/audit/verify?tenant_id=tnt_demo'
# → {"verified":true, ...}
```

The full 10-minute path — gateway call, step-up approval, revoke —
is in [Quickstart](quickstart.md); the commands are the same, only
the server is the Compose one.

## Build from source instead

If you want the image built from your checkout (e.g. you changed
code), either build in place:

```sh
docker compose up -d --build
```

or run the explicit build-profile service:

```sh
docker compose --profile build up -d api-build --build
```

That service is the same configuration as `api`, built locally and
tagged `agentic-identity-platform:local`. Target it by name: plain
`docker compose --profile build up` would also start the
image-based `api` service on the same port.

## Switching to Redis for the shared rate limiter

By default the rate limiter is shared through Postgres (the
`DATABASE_URL` is set, so the server picks the Postgres limiter).
To use Redis instead:

```sh
AIP_RATE_LIMIT_STORE=redis docker compose --profile redis up -d
```

That starts the `redis` service (Redis 7, append-only, persisted
in the `redis-data` volume) and points the server at it
(`AIP_REDIS_ADDR=redis:6379`). See [Rate limiting](rate-limiting.md).

## Local-dev tweaks

```sh
cp docker-compose.override.yml.example docker-compose.override.yml
docker compose up -d
```

The override (gitignored) exposes Postgres on `:5432` and Redis on
`:6379` for inspection, and documents the dev-only keys. Change the
host port with `AIP_HOST_PORT=18080` if 8080 is taken.

## Production checklist

Do all of these before a shared deployment:

1. **`AIP_DEV_LOGIN=false`** and configure OIDC
   (`AIP_OIDC_ISSUER`, `AIP_OIDC_CLIENT_ID`,
   `AIP_OIDC_CLIENT_SECRET`, `AIP_OIDC_REDIRECT_URL`). Dev login
   lets anyone log in as any user with no password — see
   [Security](security.md).
2. **Real keys.** `AIP_MASTER_KEY` = 64 hex chars
   (`openssl rand -hex 32`), `AIP_SESSION_SECRET` = a long random
   value. Source them from a secret manager / Docker secret, never
   a committed file. Without `AIP_MASTER_KEY` the server starts
   with an ephemeral key and data sealed under it is lost on
   restart.
3. **TLS at a reverse proxy** (Caddy / nginx / Traefik) in front of
   `:8080`, or in-process TLS (`AIP_TLS_CERT` / `AIP_TLS_KEY`).
   Never expose plain HTTP to the internet.
4. **Volumes and backups.** State lives in the `aip-data` and
   `pg-data` volumes (`redis-data` too with the redis profile).
   Back up Postgres (`pg_dump`) — the file store in `aip-data`
   alone is not a backup strategy. `docker compose down -v`
   deletes all of it; `docker compose down` (no `-v`) keeps it.
5. **Pin the image tag** (`AIP_IMAGE_TAG=1.5.0`, not `latest`) and
   **change the Postgres password** (`POSTGRES_PASSWORD` — the
   default `aip-dev-only` is public knowledge).
6. **Resource limits** are set in the compose file (api 1 CPU /
   512M, postgres 1 CPU / 512M); raise them for a busy server.

Full env-var reference: [Configuration](configuration.md).

## Stopping and updating

```sh
docker compose down        # stop, keep volumes (data survives)
docker compose down -v     # stop AND delete all data — destructive
docker compose pull && docker compose up -d   # update to the pinned tag
AIP_IMAGE_TAG=1.6.0 docker compose pull && docker compose up -d  # move version
```

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `docker compose up` pulls the image every time | Intended: `pull_policy: always` on `api`, so you always run the pinned tag. Use `--build` to build from source instead. |
| `api` never becomes `(healthy)` | `docker compose logs api`. The healthcheck runs `/app/aip health` inside the container; it fails while the server is still starting (up to ~10s `start_period`) and if `/healthz` is not 200. Check `DATABASE_URL` reaches postgres — `api` waits for postgres healthy first. |
| `aip: health check failed` in the logs | The server is up but `/healthz` is not 200. Check the api logs for a startup fatal (e.g. `AIP_RATE_LIMIT_STORE=postgres needs DATABASE_URL`). |
| Port 8080 already in use | `AIP_HOST_PORT=18080 docker compose up -d`. |
| `DATABASE_URL` / Postgres auth errors | `POSTGRES_PASSWORD` must match in both services; the default DSN in the compose file is built from it. If you changed the password after the first start, the existing `pg-data` volume still has the old one — `docker compose down -v` to reset (destructive). |
| `docker compose` not found | Install the Compose plugin (`docker-compose-plugin`); `docker compose version` should print v2.x. |
| Nothing starts / runc `setns` error | You are in the dev VM used to build this repo: **no container can start there** (runc fails with `setns: operation not permitted`). That is an environment limit, not a compose-file bug — see the test record below. |

## Test record (this branch)

- `docker compose config` validates, as do
  `docker compose --profile build config`,
  `docker compose --profile redis config`,
  `docker compose --profile build --profile redis config`, and
  `docker compose config` with `docker-compose.override.yml`
  (from the example) applied.
- **`docker compose up` itself could NOT run in this VM**, for one
  environmental reason, not a compose-file bug: no container can
  start here — runc fails with `setns: operation not permitted`
  (see `docs/adapters/docker.md`). That blocks `docker build`
  (RUN steps are containers), the api container, and the postgres
  container alike.
- What was verified instead, as the runtime equivalent of the
  compose stack: the v1.5.0 server binary run with the compose
  environment (`AIP_MODE=server`, `DATABASE_URL` to real Postgres
  16, `AIP_RATE_LIMIT_STORE=postgres`) — `/healthz`
  `{"status":"ok","version":"1.5.0"}`, `/ui` 200, dev login 200,
  exchange 200 (demo token), and the demo tenant seeded into
  Postgres. The `aip health` healthcheck path was also verified
  against that live server (exits 0 on 200, non-zero when the
  server is down or returns non-200).
- On a normal host with Docker, `docker compose up` is the
  expected path.
