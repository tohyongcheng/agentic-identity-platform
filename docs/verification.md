# Verification — how we prove it works

> "It compiles is not evidence." — pstack (Lauren Tan / @poteto)

This repo has a project verification skill and a harness that
drives the real server the way a user does, and captures proof.
It exists so that a change is never declared done on the basis
of a green build alone.

## Source

The skill follows pstack's `create-verification-skill` /
`maintain-verification-skill` (`backnotprop/pstack` — the
standalone mirror of `cursor/plugins/pstack`): five jobs —
**Launch** (start from clean, define ready), **Doctor**
(read-only check this instance is worth testing), **Drive**
(use the app the way a user would, stable handles), **Evidence**
(capture action *and* resulting state, somewhere that survives
cleanup), **Cleanup** (stop only what the run started, keep the
evidence) — plus a `features/` map, one file per user-facing
feature.

The skill in `skills/verify/` is an **original adaptation** of
those principles to this repo, written from the pstack skill
texts. No pstack files are vendored in this repo: the upstream
clone was flagged by an execution-risk check (skill repos can
carry runnable hooks/scripts), so nothing from it was copied
into the repo, PATH, or tooling. If the team later wants the
full pstack suite installed (e.g. `npx skills add
backnotprop/pstack` into an agent skills directory), that is a
separate, explicit decision — the verification skill here does
not depend on it.

## Run it

```sh
./scripts/verify.sh
```

One command: static gates (`gofmt`, `go vet`,
`go test ./... -count=1 -race`), then it builds the real server,
starts it from a clean data dir on localhost, drives the flows
over real HTTP, and prints a PASS/FAIL summary. Exit code is 0
only when every check passes.

What it drives (see `skills/verify/SKILL.md` for the full list):
dev login + RBAC, policy + grant + connection (refresh token
never returned), exchange (demo token, 300s; wrong audience
denied), gateway call (token injected upstream, placeholder in
the response, token redacted), mint, audit log, SCIM
(401 / create / list / deprovision), audit-sync honest
negatives, OTEL (health block, `X-Trace-ID`,
`broker.exchange` span), adapters + northflank not-configured,
step-up high-impact tool denied, revoke → exchange and gateway
denied.

Env overrides: `VERIFY_PORT`, `VERIFY_UPSTREAM_PORT`,
`VERIFY_KEEP=1` (leave the server running for inspection),
`VERIFY_SKIP_TESTS=1` (skip the `go test` gate — harness
iteration only, never for a release check).

## Evidence

Each run writes to `verification/evidence/<YYYYMMDD-HHMMSS>/`:

- `summary.txt` — one line per check, counts, timings, verdict.
- `<check>.json` — HTTP response bodies, **redacted** before
  writing (`demo_at_…` → `DEMO_TOKEN_REDACTED`, lease values
  redacted). Evidence never holds a live credential.
- `server.log` — server stdout/stderr, OTEL spans included.
- `upstream.log` — what the echo upstream received (auth scheme
  / token prefix / length only, never the token).
- `tests.log`, `vet.log`, `run.json` — static-gate output and a
  machine-readable summary.

Evidence survives cleanup and is git-ignored. To keep a run,
copy its directory elsewhere.

## Feature map

`skills/verify/features/` — one file per user-facing feature:
what it is, how a user reaches it, how the harness drives it,
and what end state proves it works. The map is the maintained
verification source. A feature missing from the map is not
verified. The `approvals.md` file is deliberately marked
pending: step-up approval has no workflow in main yet (v0.4a),
so the harness currently proves only that a high-impact call is
denied, not that an approval flow works.

## Maintenance loop

When the app changes, the map rots. Periodically (or after any
user-facing change):

1. One read-only pass per feature file, from source — flag drift.
2. One live run of `./scripts/verify.sh` driving every feature.
3. Fix drift in the skill / map / harness only. Never edit
   product code to make a drive pass, and never weaken a
   journey to make it pass — a behaviour the map describes that
   the app no longer does is doc drift (fix the map) or a
   product regression (report it).

## Findings from the first runs

1. **Conjunctive policy composition (product finding, 5 Dec
   2026).** `policy.Evaluate` denies a destination unless
   *every* applicable tenant policy allows it. On a freshly
   seeded server the demo policy allows only `api.github.com`
   / `httpbin.org`, so adding a second policy for
   `127.0.0.1` does not widen the allow-list — the seeded
   policy vetoes it. Consequence: a gateway call to a local
   upstream is impossible on a seeded server, and the harness
   drives the gateway against httpbin.org instead (a real
   external service the product itself lists). The denial is
   kept as an explicit regression check
   (`gateway-local-upstream-denied-403`,
   `gateway-local-denied-no-upstream-hit`). Whether
   conjunctive composition is intended is a product decision:
   if it is, document it; if not, policy evaluation should
   be per-policy (any applicable policy allowing the call
   suffices, with deny/step-up still winning).
2. **OTEL spans are batched.** A `broker.exchange` span is not
   in the log until the batcher flushes — the harness checks
   for it only after a SIGTERM shutdown, not against the live
   log. A hard `kill -9` drops buffered spans.
3. **TestE2ELaptopMode is not hermetic (test finding, 5 Dec
   2026).** It hardcodes its build dir as
   `~/workspace/agentic-identity-platform`, so running the
   suite from any other checkout (a worktree, a second clone)
   builds the WRONG tree — and fails if that tree is
   mid-change. The harness caught this live: from the
   `pstack-verification-harness` worktree, `go test` failed
   only on `TestE2ELaptopMode` with a compile error from the
   main checkout's in-progress v0.4b code
   (`PostgresStore` missing `ListTokenExceptions`). The
   harness handles it honestly: if the only failing test is
   `TestE2ELaptopMode` and the repo is not the canonical
   checkout, it records a SKIP with the reason — because the
   harness itself starts the real binary from *this*
   checkout in local mode and drives dev-login + exchange
   against it, which is the same proof against the right
   tree. The proper fix is in the test: build from the
   current module dir instead of the hardcoded path. (An
   earlier attempt to sandbox HOME for the test run was
   abandoned: it made Go re-download modules into /tmp
   and filled the 512M tmpfs.)
