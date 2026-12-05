# Mint / revoke machine secrets

## Sub-features

- `POST /v1/mint`: mint a short-lived dynamic machine secret
  (lease, value shown once, never persisted).
- `POST /v1/revoke`: cascading revocation by grant, session,
  agent or user.
- `POST /v1/secrets/rotate` and `/v1/secrets/revoke-all`
  (break-glass) — covered by the Go test suite, not by this
  harness yet.

## How to get to it (user POV)

A platform operator mints a lease for an agent (e.g. kind
`aws-sts`, TTL 900s) and the agent uses it once. When an
incident happens, the operator revokes the grant, session, agent
or user, and every outstanding lease and token for it stops
working. The user sees revocations in the audit log.

## Driving it with scripts/verify.sh

`POST /v1/mint` with `tenant_id: tnt_demo`, `agent_id: agt_demo`,
kind `aws-sts` → 200, `lease_id` present, value present.
Proves it works: the lease is minted and the value is shown
exactly once (the saved evidence redacts it). Revocation is
proved through the grant: `POST /v1/revoke` (grant) → 200, then
exchange and gateway call with that grant → 403.

## Gotchas

- Mint requires gateway auth: a session when no gateway key is
  configured, the gateway key when one is set.
- The mint response value is shown once and is not persisted —
  the harness saves it redacted. Never log the raw value.
- Secret-level rotate / revoke-all are not driven live here;
  add them to the harness when the feature map grows, don't
  claim them from the unit tests alone.
