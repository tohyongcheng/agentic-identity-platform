---
name: verify-agentic-identity-platform
description: "Drive the Agentic Identity Platform the way a user does — launch the real server from clean, exercise exchange, gateway, mint, revoke, SCIM, audit sync and OTEL over real HTTP, and capture evidence. Use when verifying a change, before a release, or when 'it compiles' is not enough. Run scripts/verify.sh."
---

# Verify — Agentic Identity Platform

> Source: pstack (`backnotprop/pstack`, Lauren Tan / @poteto) —
> `create-verification-skill` / `maintain-verification-skill` and the
> principle "It compiles is not evidence". This skill is an original
> adaptation of those principles to this repo; no pstack files are
> vendored here (see `docs/verification.md` for why).
>
> **Proof standard:** drive the real product and capture what
> happened. A check passes only when a real HTTP request returns the
> expected status *and* the resulting state is observed (audit log,
> upstream receipt, revocation actually denying the next call).
> Unit tests, `go vet`, and a successful build are prerequisites,
> never the proof.

## Surface

- **Primary surface:** a versioned REST API + server-rendered UI on
  one HTTP server (`cmd/server`). The user touches the API (token
  exchange, gateway proxy, SCIM, audit sync) and the UI
  (Platform controls vs User controls).
- **Secondary surfaces:** the `aipd` laptop binary (`cmd/aipd`),
  Docker Compose (`docker-compose.yml`, untested in this VM — no
  Docker here), Helm chart (`deploy/helm/`).
- **This skill drives the primary surface over real HTTP.**
  The `aipd` binary is covered by the Go test suite
  (`TestE2ELaptopMode`) and is not re-driven here.

## Launch

One command runs the whole harness (build, static checks, live
drives, evidence, cleanup):

```sh
./scripts/verify.sh
```

What it does, in order:

1. **Static checks** — `gofmt -l`, `go vet ./...`,
   `go test ./... -count=1 -race`. These must pass before any live
   driving starts; a red static gate is a FAIL, not a warning.
2. **Build** the real server binary from the current checkout
   (`go build -o <tmp>/aip-server ./cmd/server`).
3. **Start from clean** — a fresh temp data dir
   (`AIP_DATA_DIR=<tmp>/data`, empty, so the seeded demo tenant /
   grant / policy are created by the server itself), localhost-only
   (`--mode=local --addr=127.0.0.1:<free-port>`), dev login enabled
   (`AIP_DEV_LOGIN=true`), SCIM configured
   (`AIP_SCIM_TOKEN=verify-scim-token`,
   `AIP_SCIM_TENANT_ID=tnt_demo`), OTEL stdout exporter on
   (`AIP_OTEL_STDOUT=true`) so spans are observable in the log.
4. **Start a local upstream** — `scripts/verify/upstream.py`
   (Python 3 stdlib only), a tiny echo server on a free localhost
   port. It records only the Authorization *scheme*, the token
   *prefix* (`demo_at_`) and its length — never the token itself.
   It is the target of the *denied* local gateway call (the
   seeded policy vetoes `127.0.0.1` — see Drive step 6), proving
   the denial happens at policy, not because the upstream is
   down. The successful gateway drive goes to httpbin.org
   instead (see Drive).

**Ready means usable, not just that a process answers.**
The harness waits up to 15s for `GET /healthz` to return 200 with
`"status":"ok"` *and* `"version":"0.4.0"`, then runs Doctor (below).
A health check that passes while the seed data is missing is not
ready — Doctor verifies the seeded demo grant is exchangeable.

Env overrides: `VERIFY_PORT` (server port, default: free port),
`VERIFY_UPSTREAM_PORT`, `VERIFY_KEEP` (set to `1` to keep the
server + upstream running after the run, for manual inspection —
the harness prints the PID and URLs; you must kill them yourself),
`VERIFY_SKIP_TESTS=1` (skip the `go test` gate — only for iterating
on the harness itself, never for a release check).

## Doctor

One read-only check, run before the first drive and again after any
failed drive: is this instance worth driving?

```sh
curl -s http://127.0.0.1:<port>/healthz
curl -s http://127.0.0.1:<port>/v1/local/status -b <jar>   # after login
```

Doctor passes when: the process is the one this run started (PID
file in the evidence dir), the port is owned by it, `/healthz`
reports `status: ok`, `mode: local`, `version: 0.4.0`, and the
`observability` block reports `exporter: stdout`. If Doctor fails,
do not drive — fix the launch, or relaunch from clean. A Doctor
failure caused by skill drift (a renamed endpoint, a new version)
is drift: fix the skill/harness and retry once before calling the
run `blocked`.

**Isolation:** the harness uses a fresh temp data dir and free
localhost ports, so two runs can sit side by side. It never drives
a shared instance, and never touches a port or data dir it did not
start.

## Drive

The harness drives the app the way a user would, over real HTTP,
with a cookie jar for the session. Stable handles only: route
paths from `openapi.yaml`, seeded demo identities
(`admin@acme.example` / `user@acme.example`), and the demo grant
`grt_demo`. No screen coordinates, no internal setters, no
test-only endpoints — every drive below is a public API call a
real client could make.

Order of drives (see `scripts/verify.sh` for the exact payloads):

1. Dev login as `admin@acme.example` → 200, session cookie set.
   Negative: `user@acme.example` creating a team → 403 (RBAC).
2. Create a policy (admin) allowing `http.fetch` to `127.0.0.1`
   → 201. (The seeded demo policy only allows `api.github.com` /
   `httpbin.org`, so the local upstream needs its own policy —
   this is the harness creating verification scaffolding, not a
   product change.)
3. Create a grant for `agt_demo`, services `["127.0.0.1"]` → 201.
4. Connect a `demo` account with refresh token
   `VERIFY-REFRESH-SECRET` → 201, and the response must **not**
   contain that string.
5. Exchange the grant for audience `httpbin.org` → 200,
   `access_token` starts `demo_at_`, `expires_in` is 300.
   Negative: exchange for `evil.example` → 403.
6. Gateway call to `https://httpbin.org/bearer` → 200. Proof,
   all three: the response shows `"authenticated": true`
   (httpbin only says that when a Bearer token arrived
   upstream — injected); the response body contains the
   placeholder `oa_cred_demo_xxx`; the response body contains
   **no** `demo_at_` string (redacted). If httpbin.org is
   unreachable the checks FAIL — the journey is never weakened
   to pass offline.
   **Why httpbin, not a local upstream:** the PDP is
   conjunctive across all tenant policies, and the seeded demo
   policy only allows `api.github.com` / `httpbin.org` — a
   policy added by the harness does not widen the allow-list,
   so a gateway call to a local upstream is denied on a seeded
   server. That is a real product finding (see
   `docs/verification.md`); the harness keeps it as an explicit
   check — a call to the local upstream → 403, and the upstream
   log stays empty (the gateway refuses before calling it).
   httpbin.org is a real external service the product itself
   lists in its seeded policy and UI demo, not a mock.
7. Mint a machine secret (`/v1/mint`, kind `aws-sts`) → 200,
   `lease_id` present, value shown once.
8. Audit log (`GET /v1/audit`) contains `exchange` and
   `gateway_call` events.
9. SCIM: unauthenticated `GET /scim/v2/Users` → 401; with
   `Bearer verify-scim-token`, create a user → 201, list contains
   them, delete (deprovision) → 204, and the record is retained.
10. Audit sync: `GET /v1/audit/sync/status` → 200
    (`configured: false`); `POST /v1/audit/sync-now` → 503
    (no team server configured) — honest negative checks.
11. OTEL: `/healthz` observability block present; a request
    returns an `X-Trace-ID` header; the server log contains a
    `broker.exchange` span.
12. Adapters: `GET /v1/adapters` lists all eight; sandbox create
    with `northflank` and no credentials → 502 (not configured).
13. Revoke the grant → 200; exchange after revoke → 403;
    gateway call after revoke → 403.
14. Step-up: gateway call with high-impact tool `email.send`
    → 403 (currently step-up collapses to deny — see
    `skills/verify/features/approvals.md`; when v0.4a lands, this
    drive becomes a pending-approval flow instead).

## Evidence

Every check writes to `verification/evidence/<YYYYMMDD-HHMMSS>/`:

- `summary.txt` — one line per check (`PASS`/`FAIL` + name),
  counts, timings, and the final verdict.
- `<check>.json` — the HTTP response body for that check,
  **with tokens redacted** (`demo_at_…` → `DEMO_TOKEN_REDACTED`,
  lease values → `LEASE_VALUE_REDACTED`). The redaction is done
  by the harness before writing, so evidence never holds a live
  credential — even a demo one.
- `server.log` — the server's stdout/stderr (OTEL spans included).
- `upstream.log` — what the upstream received (scheme/prefix/
  length only, never the token).
- `tests.log`, `vet.log`, `gofmt.log` — static-gate output.
- `run.json` — machine-readable summary (checks, counts,
  duration, git commit, verdict).

**Evidence survives cleanup.** The harness kills only the server
and upstream it started (by PID file, never by process name), and
never deletes the evidence dir. After cleanup, the harness
re-checks that `summary.txt` still exists at the named location —
a cleanup that eats the proof fails the run. Evidence is
git-ignored (`verification/evidence/` in `.gitignore`); it is a
local audit trail, not committed output. To keep a run, copy its
directory elsewhere before the next run.

## Cleanup

- Kill the server and the upstream by the PIDs recorded in
  `verification/evidence/<ts>/pids.txt` — never `pkill` by name.
- Remove the temp data dir and build dir (`<tmp>/aip-verify-*`).
- Leave the evidence dir and the repo working tree untouched.
- If a drive fails mid-run, cleanup still runs (trap on exit), so
  broken attempts never strand a process or a port.

## Helpers

- `scripts/verify.sh` — the harness. Executable; run it with no
  arguments. See its header comment for the check list.
- `scripts/verify/upstream.py` — the local echo upstream
  (Python 3 stdlib only). Run by the harness, not by hand.

## Maintenance

When the app changes, the map rots. Run the maintenance loop
(pstack `maintain-verification-skill`): one read-only pass per
feature file in `skills/verify/features/`, then one live run of
this skill driving every feature, and fix drift in the skill /
map / harness only — never edit product code to make a drive pass.
A behaviour the map describes that the app no longer does is
either doc drift (fix the map) or a product regression (report
it, don't paper over it).
