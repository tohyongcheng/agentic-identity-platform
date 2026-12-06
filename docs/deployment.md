# Deployment

## Laptop (local mode)

See `docs/laptop.md`. Single binary, localhost only, no Kubernetes.

## Railway (public demo)

See `docs/deployment-railway.md` — the recommended way to put up
a public demo so people can test it. Free plan ($1/month credit,
no card), Dockerfile build via `railway.toml`, `$PORT` honoured
by the server, Postgres optional.

## Docker Compose (laptop or single server)

Full self-serve guide: [Deploying with Docker Compose](deployment-compose.md).

```sh
docker compose up
# http://localhost:8080/ui
```

The default service runs the published image
(`ghcr.io/tohyongcheng/agentic-identity-platform:1.5.0`); `docker
compose up --build` builds from source instead, and `--profile redis`
adds Redis for the shared rate limiter. Set `AIP_MASTER_KEY` (64 hex
chars), `AIP_SESSION_SECRET`, and `AIP_DEV_LOGIN=false` + OIDC env for
any shared deployment. Postgres in the compose file is the server-mode
store (`DATABASE_URL` set); without it the server uses the local file
store (see `docs/postgres.md`).

### Compose test record (v0.5, 2026-12-05)

- `docker compose config` validates (with and without the
  host-network override below); all four images the file needs
  are present and loadable: `golang:1.24-bookworm`,
  `gcr.io/distroless/static-debian12:nonroot`,
  `postgres:16-alpine`, `docker.io/clickhouse/clickstack-all-in-one:2.42.0`.
- **`docker compose up` itself could NOT run in this VM**, for one
  environmental reason, not a compose-file bug: no container can
  start here — runc fails with `setns: operation not permitted`
  (see `docs/adapters/docker.md`). That blocks `docker build`
  (RUN steps are containers), the api container, and the postgres
  container alike.
- What was verified instead, as the runtime equivalent of the
  compose stack: the v0.5 server binary run with the compose
  environment (`AIP_MODE=server`, `DATABASE_URL` to real Postgres
  16) — `/healthz` `{"status":"ok","version":"0.5.0"}`, `/ui` 200,
  dev login 200, exchange 200 (demo token), and the demo tenant
  seeded into Postgres (`tenants` = 1 row).
- On a normal host with Docker, `docker compose up --build`
  is the expected path. In this VM the daemon needed
  `--iptables=false --bridge=none --storage-driver=vfs`
  (iptables/nft needs `CAP_NET_ADMIN`, denied here) plus a
  host-network override (`network_mode: host` on all services,
  postgres on `-p 5433`, `build.network: host`); that override is
  VM-specific and intentionally not committed.

## Server / BYOC

- Run `server` with `AIP_MODE=server`, behind TLS, multi-replica.
- Fail closed: if the broker/policy is unreachable, calls are denied.
- Keys: use a KMS/HSM-backed master key in production; the local
  `AIP_MASTER_KEY` env is a dev/bootstrap mechanism.
- Northflank BYOC: deploy the API + gateway in the customer VPC, use the
  Northflank egress proxy adapter (see `docs/adapters/northflank.md`).

## Helm

`deploy/helm/agentic-identity-platform/` — Chart.yaml, values and
templates (Deployment with 2 replicas, PDB, liveness/readiness
probes, resource limits, pod anti-affinity, Service, Ingress).
`helm lint` + `helm template` pass in CI. Since v1.5 the chart wires
`DATABASE_URL` (`database.url` for dev/kind,
`database.existingSecret` for production, a Secret holding a
`DATABASE_URL` key). `AIP_MASTER_KEY` must come from a KMS-backed
Secret, never from values.
