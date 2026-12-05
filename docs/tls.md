# TLS (v1.0)

## Two modes

| Mode | How | When |
|---|---|---|
| **Behind a proxy** (default) | Server listens plain HTTP on `:8080`; the ingress / load balancer terminates TLS. | Default for Kubernetes (Helm `ingress.tls`) and Railway/Render-style deploys. |
| **In-process TLS** | Server serves HTTPS directly, min TLS 1.2. | When there is no terminating proxy, or for defence in depth behind one. |

## In-process TLS

```bash
server --tls-cert /etc/aip/tls/tls.crt --tls-key /etc/aip/tls/tls.key
# or env:
AIP_TLS_CERT=/etc/aip/tls/tls.crt AIP_TLS_KEY=/etc/aip/tls/tls.key
```

- Both files are required together. Exactly one set is a **startup
  fatal** (`tls: TLS needs both AIP_TLS_CERT and AIP_TLS_KEY`) — a
  half-configured server must never silently serve plain HTTP.
- A missing or unreadable cert/key is also fatal at startup.
- Minimum version is TLS 1.2 (`tls.Config.MinVersion`); the test
  asserts the negotiated version is ≥ 1.2 and that plain HTTP to the
  TLS port gets a 400, never a served response.

## Helm

- `tls.enabled: true` + `tls.secretName` mounts a Secret's
  `tls.crt` / `tls.key` at `/etc/aip/tls` and sets the env vars.
- `ingress.tls.enabled` + `ingress.tls.secretName` terminates TLS
  at the ingress instead (the default mode). Do not enable both
  unless you want TLS at both layers.

## Certificates

The platform does not generate or renew certificates. Bring your
own (cert-manager, Let's Encrypt, your CA) and mount them as a
Secret. The smoke test in `cmd/server/main_test.go` generates a
self-signed localhost cert with the stdlib only, to prove the
handshake path — it is test code, never shipped.

## CLI against a self-signed cert

`aip` verifies TLS by default. For a dev server with a self-signed
cert only: `AIP_TLS_INSECURE=true aip ...`. This skips verification
— never use it against a server you do not control. Production
servers must present a cert the CLI trusts.
