# Sandbox adapters

## Sub-features

- Adapter contract: Create/Destroy/Attest/InjectPlaceholder/
  RouteEgress/Observe. Eight adapters: local, northflank-byoc,
  e2b-firecracker, daytona, modal, vercel, cloudflare,
  microsandbox.
- `GET /v1/adapters`: capability profiles for every adapter.
- Honest not-configured errors: no live API call is claimed
  without credentials.

## How to get to it (user POV)

A platform operator picks a sandbox runtime for an agent
session. The adapter creates the session, forces its egress
through the gateway, and destroys it on end. The operator can
see each adapter's capability profile (what it can attest, how
it forces egress, known weaknesses).

## Driving it with scripts/verify.sh

`GET /v1/adapters` → 200 and lists `local` and `northflank`.
`POST /v1/sandbox/create` with adapter `northflank` and no
credentials → 502 (not configured). Proves it works: the
registry is complete and the adapter refuses to pretend it
provisioned something it did not.

## Gotchas

- No adapter has a live API call in this repo — every cloud
  adapter is a config/not-configured stub. The harness proves
  the honest failure, not a live provisioning. Live calls and
  a conformance suite (bypass, secret-scan, destroy, resume,
  cross-tenant) are v0.4/v0.5 work.
- The local adapter is a dev stub, honestly labelled *not* a
  security boundary. Never drive it as proof of isolation.
