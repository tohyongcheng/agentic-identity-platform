# Conformance + portability suite (v0.5)

`internal/conformance` proves, against any adapter, that the
sandbox contract holds — and that it holds the same way on every
adapter. It is the executable form of spec §9 (adapters) and §12
(conformance).

## Checks

| Check | What it proves |
|---|---|
| `no-secret-in-sandbox` | The sandbox holds the placeholder the broker issued, never the secret value. Creates a session, injects a placeholder, reads it back, asserts exact equality and absence of the (random, fake) secret. |
| `secret-scan` | No observable file contains a credential-shaped value (`AKIA…`, `sk-live-…`, `ghp_…`, `xox[baprs]-…`, `-----BEGIN … PRIVATE KEY-----`). |
| `destroy-removes` | `Destroy` removes the session: Attest and ReadFile fail afterwards, and a fresh session can be created. |
| `cross-tenant-isolation` | Two tenants' sessions are distinct resources; destroying A's session leaves B's intact. |
| `portability-two-adapters` | The same lifecycle flow behaves identically on two adapters (same pass/skip per check). A behavioural difference is a portability failure. |

All checks use a random **fake** secret per run (never a real
credential) and destroy every session they create.

Adapters expose sandbox file contents for verification through the
optional `ContentReader` interface (`ReadFile`). An adapter without
it skips the content checks with an explicit `Skipped`, never a
silent pass.

## Running it

```sh
go test ./internal/conformance/ -count=1 -v
# live Docker engine (needs a reachable Engine socket):
AIP_TEST_DOCKER_LIVE=1 go test ./internal/conformance/ -count=1 -v
```

## Results (2026-12-05, this VM)

- Local adapter: all checks pass.
- Portability local-vs-mem (in-memory test adapter): pass.
- Portability local-vs-docker (fake Engine API, exercising the
  real `DockerAdapter` code): pass.
- The suite catches a leak: `TestConformanceDetectsSecretLeak`
  proves an adapter that writes a credential-shaped value instead
  of the placeholder fails `no-secret-in-sandbox`.
- Live Docker conformance **skips honestly** in this VM: runc
  cannot start any container here (`setns` denied — see
  `docs/adapters/docker.md`), so the probe Create fails with that
  restriction and the test skips with the reason instead of
  failing on an environmental limit. The live paths that do work
  (Ping, create record, Attest, Inject, Read, Destroy) are covered
  by `TestDockerLive`.

## Finding fixed by the suite (v0.5)

The local adapter's `Attest` used to succeed for destroyed
sessions — it never checked the session directory existed. The
`destroy-removes` check caught it; `Attest` now stats the session
dir and returns an error for a destroyed session.
