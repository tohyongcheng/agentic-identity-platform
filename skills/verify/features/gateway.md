# Gateway proxy (inject + redact)

## Sub-features

- `POST /v1/gateway/call`: policy check per call, token exchange,
  injection of the token upstream, redaction of the token from
  the response (placeholder restored).
- Destination bound to the granted audience (`CallChecked`).
- High-impact tools step up (currently collapse to deny until
  v0.4a — see `approvals.md`).

## How to get to it (user POV)

An agent asks the gateway to call a tool on its behalf, naming
the grant, audience and URL. The agent holds only the placeholder
`oa_cred_demo_xxx`. The gateway returns the upstream response
with the placeholder in place of the token. The user sees the
call in the audit log as `gateway_call`.

## Driving it with scripts/verify.sh

After the exchange drives, the harness calls
`POST /v1/gateway/call` against `https://httpbin.org/bearer`.
Proves it works — all three: the response shows
`"authenticated": true` (httpbin only says that when a Bearer
token arrived upstream — injected); the gateway response
contains the placeholder `oa_cred_demo_xxx`; the response
contains no `demo_at_` string at all (redacted). After the
grant is revoked, the same call → 403.

## Gotchas

- **The gateway cannot reach a local upstream on a seeded
  server.** The PDP is conjunctive across all tenant policies:
  the seeded demo policy only allows `api.github.com` /
  `httpbin.org`, so adding a policy for `127.0.0.1` does not
  widen the allow-list. The harness keeps this as an explicit
  regression check (local call → 403, upstream log stays
  empty). This is a product finding, not a harness bug — see
  `docs/verification.md`. If the product changes policy
  composition to per-policy (disjunctive) evaluation, update
  this file and drive the local upstream instead.
- httpbin.org is a real external service, listed in the
  product's own seeded policy and UI demo. If it is
  unreachable the gateway checks FAIL — the journey is never
  weakened to pass offline.
- The local echo upstream (`scripts/verify/upstream.py`) is
  still started by the harness: it is the target of the
  denied local call, proving the denial happens at policy,
  not because the upstream is down. Its log records only the
  token prefix and length, never the token.
- A gateway response that contains the placeholder but also a
  `demo_at_` string anywhere is a redaction failure, not a pass.
