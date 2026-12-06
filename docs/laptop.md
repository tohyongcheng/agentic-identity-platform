# Laptop / local deployment

## What it is

A single binary (`aipd`, or `server --mode=local`) that runs the whole
platform on a developer laptop: API + UI + broker + gateway on
`127.0.0.1:8080` only, with a local encrypted vault. macOS (Apple Silicon)
and Linux. No Kubernetes, no server, no network exposure.

```sh
go build -o aipd ./cmd/aipd
./aipd serve --addr 127.0.0.1:8080
# or: go build -o server ./cmd/server
#      server --mode=local --addr 127.0.0.1:8080 --data-dir ~/.aip/data
```

Docker Compose also works on a laptop without Kubernetes:
`docker compose up --build` (see `docker-compose.yml`).

The same API and the same UI work locally and against a team server —
the only difference is the config (`AIP_MODE=local` vs `server`, and
`AIP_TEAM_SERVER` for audit sync).

## Threat model — read this first

**A laptop is a trusted device, not a sandbox host.**

- The local broker is for *the developer's own agents*. Secrets stay on
  the device. There is no multi-user isolation on a laptop: anyone who
  can log in to the laptop can, in principle, reach the local daemon.
- The local adapter is **not** a security boundary (its capability profile
  says so). Do not run untrusted agents in local mode expecting sandbox
  isolation — use a team server / BYOC sandbox for that.
- The local daemon binds to localhost only. It must never be exposed on
  a LAN or the internet.
- Revocation and audit sync to the team server when online
  (`AIP_TEAM_SERVER`): audit events are queued locally and pushed when
  connectivity returns. Audit sync is implemented (v0.3, watermarked,
  deduped — see `docs/audit-sync.md`); local audit is authoritative
  on the device until a sync succeeds. Revoking on the team server
  does not revoke local tokens; revoke locally too.

## Local key storage (honest status)

`internal/localkeychain` reports exactly which backend is in use
(`GET /v1/local/status`):

| OS | Backend in v0.1 | Hardware backing? |
|---|---|---|
| macOS | `security` CLI (Keychain) | No — software key in the Keychain in v0.1. Secure Enclave-backed items are a roadmap item. |
| Linux | `secret-tool` (Secret Service) if present | Depends on the provider; TPM backing is not guaranteed. |
| Fallback | 0600 file under the data dir | No. |

The master key is created on first run and stored via the backend above.
If the backend is unavailable, the daemon still starts and reports
`encrypted-file` — it does not silently claim hardware backing.

## Data

- State: `<data-dir>/state.json` (0600), JSON snapshot of tenants/grants/etc.
- Vault key: via the keychain backend above.
- Sandboxes: `<data-dir>/sandboxes/<session-id>/` (local adapter only).
- Postgres is optional in local mode; v0.1 uses the file store.
  SQLite is a v0.2 option (no CGO sqlite driver is bundled in v0.1).
