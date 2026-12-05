# Token exchange

## Sub-features

- Exchange a grant for a short-lived, audience-bound access token
  (`POST /v1/exchange`, RFC 8693-style).
- Wrong audience, expired grant, revoked grant/session/agent/user
  all deny with 403.
- Demo provider mints clearly-labelled `demo_at_…` tokens; a real
  provider is never silently substituted (v0.3).

## How to get to it (user POV)

A user creates a grant for an agent ("Read GitHub issues",
services `api.github.com`), connects an account, and the gateway
exchanges that grant at call time. The user never sees the access
token — only the gateway does. The user can see their grants at
`GET /v1/grants` and the exchange in `GET /v1/audit`.

## Driving it with scripts/verify.sh

Dev login as `admin@acme.example`, create a policy allowing
`http.fetch` to `127.0.0.1`, create a grant for `agt_demo` with
services `["httpbin.org"]`, connect a `demo` account, then
`POST /v1/exchange` with that grant and audience `httpbin.org`.
Proves it works: 200, `access_token` starts `demo_at_`,
`expires_in` is 300. Negatives in the same run: audience
`evil.example` → 403; after the grant is revoked → 403.

## Gotchas

- Exchange needs a session (dev login) when no gateway key is
  configured. In production, set `AIP_GATEWAY_KEY` — then only
  the gateway key is accepted.
- The seeded demo grant only covers `api.github.com`, and the
  seeded demo policy only allows `api.github.com` /
  `httpbin.org`. The harness creates its own grant for
  `httpbin.org` — the only externally reachable host the
  seeded policy allows. A grant for `127.0.0.1` cannot be
  exchanged on a seeded server: the PDP is conjunctive across
  all tenant policies, so the seeded policy vetoes it. That is
  a product finding (see `docs/verification.md`), not a
  harness bug.
- `requested_permission_set` must equal the grant's permission
  set (equality, not intersection — sub-agent narrowing is a
  known gap, see the architecture audit).
