# Docker adapter (v0.5)

The Docker adapter is the first adapter that makes **real** sandbox
API calls: it talks to the Docker Engine API over the local unix
socket and creates a real container per session. It is the
live-adapter reference for the conformance suite
(`internal/conformance`).

## Configuration

| Env var | Default | Meaning |
|---|---|---|
| `AIP_DOCKER_SOCKET` | `/var/run/docker.sock` | Engine socket |
| `AIP_DOCKER_IMAGE` | `alpine:3.20` | Image per session |
| `AIP_DOCKER_NETWORK` | `none` | `NetworkMode` — `none` = no egress at all |
| `AIP_DOCKER_CMD` | `sleep 3600` | Command run in the container |
| `AIP_DOCKER_READONLY` | `false` | Set `true` for a read-only root filesystem |

Without a reachable Engine socket every method returns a clear
"not configured" error, like the other adapters. If the image is
not present locally, `Create` pulls it once and retries.

## What it does per session

- `Create` — `POST /containers/create` with labels
  `aip.session` / `aip.tenant`, `HostConfig.NetworkMode` as
  configured (default `none`), then `POST .../start`. Returns the
  container ID. A start failure cleans up the container and is
  returned as an error — never faked as success.
- `Destroy` — `DELETE /containers/{name}?force=true`. Removing an
  already-gone container is not an error.
- `Attest` — `GET /containers/{name}/json`: status, running flag,
  image, networks.
- `InjectPlaceholder` — `PUT /containers/{name}/archive?path=/`
  with a tar carrying `run/aip/<name>` (directory entries included,
  because the archive API requires the target path to exist). The
  agent sees the placeholder, never the real secret.
- `ReadFile` — `GET .../archive?path=/run/aip/<name>`; used by the
  conformance suite to prove the placeholder is what the sandbox
  holds. Not part of the `Adapter` interface.
- `RouteEgress` — returns `""`: with `NetworkMode: none` there is
  no egress at all, so there is no proxy URL to return.

## Security notes

- No privileged flag, no host mounts, no network by default.
- Container escape is out of scope for this adapter — run it on a
  hardened host; a privileged container is never created.
- Attestation is "weak" (container metadata). SPIRE/SVID
  attestation of the workload is separate (see `docs/attestation.md`).

## Tested live (2026-12-05, this VM)

- Engine API live: Ping, create record, Attest (`status=created`,
  `networks=[none]`), InjectPlaceholder + ReadFile round-trip,
  Destroy — all against the real daemon. See
  `TestDockerLive` in `internal/adapters/docker_live_test.go`.
- Full conformance suite + local-vs-docker portability run against
  the real adapter code with a fake Engine API
  (`TestConformanceDockerFakeEngine`); the live-engine conformance
  run skips honestly when the engine cannot start containers.

## Known environmental limits (this VM)

1. **The Docker daemon cannot pull images here.** Its Go HTTP
   client gets TLS handshake timeouts / EOF through the VM's egress
   proxy, while `curl` through the same proxy works. Images were
   fetched with a curl-based fetcher (`/tmp/fetch_image.py`, not
   part of the repo) and loaded with `docker load`. On a normal
   host `docker pull` works and the adapter's auto-pull on 404
   applies.
2. **runc cannot start any container in this VM.** `setns` into
   the container mount namespace is denied
   (`error spawning mount remapping thread: ... setns: operation
   not permitted`), verified with plain `docker run` and with
   `runc` directly, rootful and rootless. The daemon therefore
   runs with `--iptables=false --bridge=none --storage-driver=vfs`
   (iptables/nft needs `CAP_NET_ADMIN`, which the VM denies).
   Container *start* is blocked by the sandbox; container
   create/inspect/archive/delete all work live.
