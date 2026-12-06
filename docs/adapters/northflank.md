# Northflank adapter

Spec §4A / §9: on Northflank BYOC, keep the Northflank egress proxy as
the gateway's egress transport.

## What the adapter does in v0.1

- `RouteEgress(session)` returns `NORTHFLANK_EGRESS_PROXY_URL`.
- `Create(session)` records the session against the configured egress
  proxy and returns a `northflank://…` runtime ID.
- `Profile()` declares the capability profile honestly, including the
  bypass risk that must be verified (direct IP, DNS, IPv6).

## What it does NOT do (yet)

- Live Northflank API calls to create/destroy workloads. Without
  `NORTHFLANK_API_URL` + `NORTHFLANK_EGRESS_PROXY_URL` set, every
  operation returns a clear `northflank adapter not configured` error —
  it does not fake success.
- Per-destination header injection inside Northflank itself. Injection
  is done by the platform gateway (PEP) in front of Northflank egress:
  sandbox → PEP → Northflank egress → downstream.

## Configure

```sh
NORTHFLANK_API_URL=https://api.northflank.com
NORTHFLANK_EGRESS_PROXY_URL=https://egress.internal.example:8443
NORTHFLANK_API_TOKEN=<from env only, never committed>
```

Deploying the broker itself on Northflank (the Omnigent slice):
`deploy/northflank/README.md` — `aip` service + Postgres addon +
per-session `token-socket` service, secret groups, GitHub OAuth
app steps. The full slice (socket protocol, GitHub flow, Omnigent
config, what is still untested) is `docs/omnigent-slice.md`.

## Verify before claiming conformance

1. Northflank egress cannot be bypassed from the sandbox.
2. Injection is per-destination.
3. The decision ID is logged on both sides so the logs join.
