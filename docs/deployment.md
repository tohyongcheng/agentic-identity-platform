# Deployment

## Laptop (local mode)

See `docs/laptop.md`. Single binary, localhost only, no Kubernetes.

## Railway (public demo)

See `docs/deployment-railway.md` — the recommended way to put up
a public demo so people can test it. Free plan ($1/month credit,
no card), Dockerfile build via `railway.toml`, `$PORT` honoured
by the server, Postgres optional.

## Docker Compose (laptop or single server)

```sh
docker compose up --build
# http://localhost:8080/ui
```

Set `AIP_MASTER_KEY` (64 hex chars), `AIP_SESSION_SECRET`, and
`AIP_DEV_LOGIN=false` + OIDC env for any shared deployment. Postgres in
the compose file is for the v0.2 store migration; v0.1 does not require it.

## Server / BYOC

- Run `server` with `AIP_MODE=server`, behind TLS, multi-replica.
- Fail closed: if the broker/policy is unreachable, calls are denied.
- Keys: use a KMS/HSM-backed master key in production; the local
  `AIP_MASTER_KEY` env is a dev/bootstrap mechanism.
- Northflank BYOC: deploy the API + gateway in the customer VPC, use the
  Northflank egress proxy adapter (see `docs/adapters/northflank.md`).

## Helm (skeleton)

`deploy/helm/agentic-identity-platform/` — Chart.yaml, values and a
Deployment template. It is a skeleton in v0.1: fill in image, ingress,
KMS-backed secrets and probes before production use.
