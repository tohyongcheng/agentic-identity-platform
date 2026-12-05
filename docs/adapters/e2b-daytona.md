# E2B and Daytona adapters — v0.2

Both adapters follow the same honest pattern as Northflank
(`docs/adapters/northflank.md`): configured via environment, a clear
"not configured" error without credentials, and **no live API call
is claimed** — Create records the session, it does not yet create a
real sandbox via the provider API. Live creation is the next step
for each.

## E2B (`e2b`)

- Env: `E2B_API_KEY` (required), `E2B_API_URL` (default
  `https://api.e2b.dev`).
- Runtime: Firecracker microVM per sandbox (own guest kernel).
- Egress: controlled by the sandbox's network configuration, not a
  proxy URL — `RouteEgress` returns `""`. Policy must narrow grants
  accordingly. Credential injection at the E2B egress proxy
  (`Secret.fill`) is planned, not yet called by this adapter.
- Attestation: weak — E2B sandbox metadata only.
- Next step: call the E2B API (`POST /sandboxes`) from `Create`,
  store the real sandbox ID, wire `Secret.fill` for injection, and
  conformance-test against a real E2B account.

## Daytona (`daytona`)

- Env: `DAYTONA_API_KEY` (required), `DAYTONA_API_URL` (default
  `https://app.daytona.io/api`), `DAYTONA_OUTBOUND_PROXY_URL`
  (optional — the chained outbound proxy).
- Runtime: container per sandbox (optional Kata/Sysbox microVM).
- Egress: `RouteEgress` returns `DAYTONA_OUTBOUND_PROXY_URL` when
  set, otherwise `""`. Credential injection via the chained
  outbound proxy is planned, not yet called.
- Attestation: weak — Daytona sandbox metadata only.
- Next step: call the Daytona API from `Create`, store the real
  sandbox ID, verify the outbound proxy cannot be bypassed (direct
  IP, DNS, IPv6), and conformance-test against a real Daytona
  account.

## Security notes (both)

- API keys come from env only and are never logged, never appear in
  adapter profiles, and never enter the sandbox.
- Neither adapter is a security boundary on its own: the sandbox
  must not be able to bypass its egress controls, and the gateway
  must still inject credentials (the agent never holds them).
- Do not mark either adapter as production-ready until the
  conformance suite in the spec (§9) passes against the live
  provider.
