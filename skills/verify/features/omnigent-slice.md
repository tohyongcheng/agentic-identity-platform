# Omnigent minimal slice (GitHub on Northflank)

## Sub-features

- `token-socket` serves one grant's tokens at `GET /token` on a
  per-session Unix socket, minting through `POST /v1/exchange`
  (`cmd/token-socket`, `internal/tokensocket/`).
- The socket serves the real GitHub token (not a demo token, not
  the `oa_cred_*` placeholder), caches inside the TTL, refreshes
  after expiry, and answers 503 — never a stale token — once the
  grant is revoked.
- A fresh socket started after a revoke answers 503 on its first
  read: the next mint is dead.

## How to get to it (user POV)

A user connects GitHub once in AIP, creates a grant for
`api.github.com`, and the Omnigent session's `credential_proxy`
(`gh_basic`, `unix_socket` source) resolves its token from the
socket. Inside the sandbox, `gh api` works with only an
`oa_cred_*` placeholder in the env. Ending the session and
revoking the grant kills the next mint. See
`docs/omnigent-slice.md`.

## Driving it with scripts/verify.sh

After the exchange checks, the harness builds `token-socket`,
starts it against the live harness server (demo grant,
`httpbin.org` audience, dev-login session cookie from the jar),
and reads the socket with the same `GET /token` request Omnigent
sends. Proves it works: 200 + a `demo_at_…` token. After the
revoke step, a fresh socket (empty cache) is started and must
answer 503. Evidence is redacted — the reader prints only the
status and whether the body is a demo token, never the token.

## Gotchas

- The socket caches a minted token until 60s before expiry, so a
  socket started *before* a revoke still serves its cached token
  until the TTL ends. That is the documented bounded window
  (token TTL / `refresh_interval_seconds`), not a leak — the
  harness therefore checks the 503 on a *fresh* socket, and the
  Go E2E test uses a 2s provider TTL to prove the same point.
- The harness server has no gateway key, so the socket
  authenticates with the dev-login session cookie (`--cookie-file`
  on the curl jar). Production uses `X-AIP-Gateway-Key`.
- The demo token in the harness is `demo_at_…` by design (demo
  grant, no real provider). The Go E2E test
  (`TestOmnigentSliceGitHubEndToEnd`) is the one that proves the
  real GitHub provider path, against a local token endpoint.
