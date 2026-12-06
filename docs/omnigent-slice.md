# Omnigent minimal slice: GitHub credentials via AIP on Northflank

> Status: built on branch `integration-omnigent-slice`, from main
> `f8c553a` (v1.5.0). Nothing pushed, nothing deployed live. The
> design this implements is `docs/omnigent-integration.md` (branch
> `design-omnigent-integration`, merged into this branch).
>
> Decisions fixed by Yong: sandbox provider is **Northflank BYOC**;
> he builds his own container image; first credential is **GitHub**
> (GitLab second, same pattern — docs only in this slice).

## 1. What the slice is

One provider, one host, one credential, end to end:

```
user ──OAuth──► AIP broker (Northflank) ──exchange──► token-socket
   (GitHub)        grant + vault + PDP + audit        (per session,
                                                        next to the
                                                        Omnigent server)
                                        │
                                        ▼ GET /token on a Unix socket
                              Omnigent credential_proxy
                              (gh_basic, unix_socket source)
                                        │
                                        ▼ egress MITM proxy injects
                              sandbox agent runs `gh api`
                              with only an oa_cred_* placeholder
```

The agent never holds a real token. The broker never enters the
sandbox. The socket never holds a refresh token. Revoking the grant
kills the next mint.

## 2. The pieces (all in this repo)

| Piece | Where | What it is |
|---|---|---|
| AIP broker + gateway | `deploy/northflank/README.md` | Shared service in Yong's Northflank cluster: `aip` from the root `Dockerfile`, Postgres addon, secret group. |
| `token-socket` binary | `cmd/token-socket/`, `internal/tokensocket/` | **New in this slice.** Serves one grant's tokens at `GET /token` on a per-session Unix socket, minting through `POST /v1/exchange`. Shipped in the same image (`/app/token-socket`); run as a second service next to the Omnigent server, never inside a sandbox. |
| GitHub provider | `internal/oauthproviders/` (existing, v0.3) | Real OAuth 2.0: `NewGitHub`, refresh-token grant `Mint`, provider-side `Revoke` (v1.2). No code change in this slice — the slice wires and proves it. |
| Omnigent config | §5 below | `gh_basic` + `unix_socket` source + `egress_rules`, verified against the Omnigent checkout. |

## 3. GitHub flow, step by step

1. **OAuth app.** GitHub → Developer settings → OAuth Apps. Callback
   URL must be exactly the broker's public URL +
   `/auth/oauth/callback` (see `deploy/northflank/README.md`).
   Client ID + secret go in the Northflank secret group as
   `AIP_GITHUB_CLIENT_ID` / `AIP_GITHUB_CLIENT_SECRET`. The provider
   registers only when both are set; otherwise an exchange for a
   GitHub audience fails loudly ("oauth provider github not
   configured") — a demo token is never silently substituted.
2. **User connects.** `GET /auth/connect?provider=github` → GitHub
   authorize (PKCE S256) → callback exchanges the code; the broker
   encrypts the refresh token into a `Connection` immediately. The
   refresh token is never returned to any caller.
3. **Grant.** A grant for the session's agent: permission set
   `Read GitHub`, permissions `repo:read`, services
   `api.github.com`. (Agent registration via `POST /v1/agents` is
   still in flight on `feature-register-agent`; until it lands,
   register the agent through the store / seeded demo agent.)
4. **Exchange.** `POST /v1/exchange` with
   `{grant_id, agent_id, session_id, audience: "api.github.com",
   requested_permission_set: "Read GitHub", tool: "http.fetch"}`,
   authenticated by `X-AIP-Gateway-Key`. The broker runs the shared
   path — chain verification, audience binding (RFC 8707), PDP,
   rate limits, quota — then `provider.Mint(refresh, …)`, which
   calls GitHub's token endpoint with `grant_type=refresh_token`
   and returns a short-lived access token (`expires_in` 300 for a
   GitHub OAuth app with expiring tokens). Response:
   `{"access_token":"gho_…","expires_in":300,"provider":"github"}`.
   A `demo_at_…` token here means no GitHub connection backs the
   grant — stop, do not ship it.
5. **Socket.** `token-socket` mints through that same exchange and
   serves the token at `GET /token`. It caches until 60s before
   expiry (capped at half the TTL for short-lived tokens) and
   re-mints on demand — which is exactly what Omnigent's
   `refresh_interval_seconds: 240` asks for.
6. **Revoke.** `POST /v1/revoke {"kind":"grant","id":…}` (or
   session/user/agent) cascades: local revoke + shared revocation
   cache + SSF/CAEP signal + provider-side token revocation
   (GitHub `DELETE /applications/{client_id}/token`, best-effort,
   audited). The next mint fails; the socket answers 503.

### GitLab (second, same pattern — not built here)

GitLab is the same shape with a different provider: an OAuth app,
`POST /oauth/token` refresh-token grant, `POST /oauth/revoke` for
provider-side revocation, audience `gitlab.com` / your self-hosted
host, and a `gitlab` entry in `providerForAudience`. Nothing in the
socket, the Omnigent config, or the Northflank deploy changes except
the audience and the provider registration. Building the GitLab
provider is a follow-up, not part of this slice.

## 4. `token-socket` reference

```
token-socket --socket /run/aip/<session>/broker.sock \
  --broker-url http://<aip-internal-host>:8080 \
  --grant-id <grant> --agent-id <agent> --session-id <session> \
  --audience api.github.com
```

| Flag / env | Default | Notes |
|---|---|---|
| `--socket` / `AIP_TOKEN_SOCKET` | — (required) | Per-session path, e.g. `/run/aip/<session>/broker.sock`. Parent dir created `0700`, socket `0600`. Removed on shutdown. |
| `--broker-url` / `AIP_BROKER_URL` | `http://127.0.0.1:8080` | Private broker URL. Same project → internal hostname, never the public one. |
| `--gateway-key` / `AIP_GATEWAY_KEY` | — | Production auth. Same value as the broker's `AIP_GATEWAY_KEY`. |
| `--session-cookie` / `AIP_SESSION_COOKIE`, `--cookie-file` / `AIP_TOKEN_COOKIE_FILE` | — | Dev/harness auth: an `aip_session` cookie value, or a curl jar to read it from. Used only when no gateway key is set. |
| `--grant-id` / `AIP_TOKEN_GRANT_ID` | — (required) | One grant per socket. |
| `--agent-id` / `AIP_TOKEN_AGENT_ID` | — (required) | |
| `--session-id` / `AIP_TOKEN_SESSION_ID` | — | Should equal the Omnigent session id (one namespace). |
| `--audience` / `AIP_TOKEN_AUDIENCE` | `api.github.com` | |
| `--permission-set` / `AIP_TOKEN_PERMISSION_SET` | — | Must equal the grant's permission set when set. |
| `--tool` / `AIP_TOKEN_TOOL` | `http.fetch` | |

Behaviour, all tested (`internal/tokensocket/`):

- Only `GET /token` exists; other paths 404, other methods 405.
- A mint failure is **503** and the cache is dropped — the socket
  never serves a stale token.
- Tokens are validated to Omnigent's shape (non-empty, ≤ 64 KiB,
  no CR/LF) before serving; a bad token is a 503, never served.
- The token value is never logged.
- One exchange call per refresh window, not per read: reads inside
  the TTL are cache hits.

## 5. Omnigent side (verified against the checkout)

Omnigent checkout: `~/workspace/omnigent`, HEAD `d969d67c8`.
Verified references — re-check them if the checkout moves:

- Socket protocol: `omnigent/inner/credential_proxy.py`,
  `_resolve_secret`, unix_socket branch (~L357–380): dials the Unix
  socket, sends exactly `GET /token HTTP/1.1`, 5s deadline
  (`_BROKER_SOURCE_TIMEOUT_SECONDS = 5`, L60), body ≤ 64 KiB
  (`_MAX_BROKER_TOKEN_BYTES = 65536`, L61), token stripped, CR/LF
  rejected. Any non-200 is "credential broker returned an
  unsuccessful response".
- Refresh: `RefreshingSecretProvider` (same file, ~L300–344):
  re-resolves on `refresh_interval_seconds`; a failed refresh never
  falls back to the old secret.
- Preset: `omnigent/spec/parser.py`, `_CredentialSourceModel`
  (~L1685–1765) and `_normalize_gh_basic` — `gh_basic` takes a
  `source` plus at most one of `target`/`targets`, defaults to
  `github.com` + `api.github.com`, emits a `token`-scheme binding
  for the API host and injects `GH_TOKEN` / `GITHUB_TOKEN`
  (placeholders) itself; no `env` shim allowed on `gh_basic`.
  `refresh_interval_seconds` requires a `file` or `unix_socket`
  source.
- Egress + proxy: `designs/SANDBOX_CREDENTIAL_PROXY.md` (~L110–140)
  and `docs/AGENT_YAML_SPEC.md` (~L865–915) — including a real
  `unix_socket` example (`unix_socket: /private/model-token.sock`,
  `refresh_interval_seconds: 300`).
- Placeholder guard: `credential_proxy.py` `CredentialRewriteRule`
  (~L88–135) — a request carrying an `oa_cred_*` placeholder bound
  to a different host is rejected with HTTP 403; swap-on-access
  injects on bare requests.

### Config (per Omnigent session, local `linux_bwrap` first)

```yaml
os_env:
  sandbox:
    type: linux_bwrap
    egress_rules:
      - "* github.com/**"
      - "* api.github.com/**"
    credential_proxy:
      # gh_basic: git host is pure swap-on-access; the API host
      # injects GH_TOKEN/GITHUB_TOKEN because gh gates on a local token.
      - type: gh_basic
        source:
          unix_socket: /run/aip/<session_id>/broker.sock
          refresh_interval_seconds: 240
```

Notes:

- `credential_proxy` **requires** `egress_rules` and a
  hard-isolating backend (`linux_bwrap` / `darwin_seatbelt`) — the
  parser rejects it otherwise. `gh_basic` on `darwin_seatbelt` is
  rejected at parse time (Go's `gh` ignores the MITM CA on macOS),
  so the first slice is Linux.
- The socket path is per-session, owned by the trusted parent,
  never visible inside the sandbox. The sandbox env holds only the
  `oa_cred_*` placeholder (injected by the parent for `gh`), or
  nothing at all for swap-on-access tools.
- `refresh_interval_seconds: 240` with a 300s token: Omnigent
  re-resolves every 4 minutes, the socket re-mints 60s before
  expiry — the token is always live, never stale.
- Until the Omnigent server starts one `token-socket` per session
  itself, start it by hand per session and kill it on session end
  (a socket left running after its session ends is a live token
  source for a dead session). Revoke the grant as part of session
  teardown — see §6.

### End-to-end proof (by hand, once deployed)

1. Start the broker (Northflank), connect GitHub, create the grant.
2. Start `token-socket` for the session; confirm the socket file
   exists (`stat` → socket, `0600`).
3. Start the Omnigent session with the config above; inside the
   sandbox run `gh api user` — it must succeed, and `env | grep
   GH_TOKEN` must show only an `oa_cred_…` placeholder, never a
   `gho_…` token.
4. From outside, `curl` the socket's token and confirm it is a
   `gho_…` token the proxy injected — i.e. the sandbox never saw
   what the proxy used.
5. End the session, revoke the grant, confirm the next `gh api`
   fails and the socket answers 503.

## 6. Revocation window (honest limit)

Revocation kills the **next mint**, not a token already minted:
a 5-minute bearer token already handed to the egress proxy lives
until it expires, and Omnigent caches the resolved secret for
`refresh_interval_seconds` (240s here). So the worst case after a
revoke is bounded by the shorter of the token TTL and the refresh
interval — at most ~4 minutes with the settings above, and the
socket itself never serves a cached token past its expiry. That is
the standard short-lived-token trade-off, and the same window
Omnigent's own refresh cache already has. Do not claim instant
revocation of in-flight tokens. The gateway path
(`POST /v1/gateway/call`) checks revocation per call, so
policy-gated calls deny immediately.

## 7. What is tested here (and what is not)

Tested in this VM, all green (see §8):

- `internal/tokensocket/`: socket serves, caches until the margin,
  refreshes after expiry, never serves stale on mint failure, 404/
  405 negatives, socket `0600`, token validation.
- `internal/api` E2E (`TestOmnigentSliceGitHubEndToEnd`,
  `TestOmnigentSliceTokenRefresh`): the real GitHub provider `Mint`
  (refresh-token grant) against a local token endpoint, the real
  broker exchange over HTTP, the real socket, and a simulated
  Omnigent consumer speaking the exact socket protocol. Proves the
  socket serves a `gho_…` token (not demo, not placeholder), the
  provider is called once per TTL, wrong-audience exchange denies,
  and revoke makes the next socket read 503.
- `scripts/verify.sh` (+3 checks, 47 total): builds
  `token-socket`, drives it against the live harness server
  (demo grant), asserts the socket serves a `demo_at_…` token, and
  asserts a fresh socket started after the grant is revoked
  answers 503.

**Not tested:**

- **No live Northflank run.** No Northflank account, cluster, or
  API key exists in this VM. The deploy guide is the standard
  Northflank flow, not a verified deployment. The first real
  deploy is the test of `deploy/northflank/README.md`.
- **No live GitHub OAuth app.** The flow is proven with the real
  provider code against a local token endpoint, not a real GitHub
  token. The first real connect (OAuth app + callback) is still
  to be done by Yong.
- **No live Omnigent session.** The Omnigent consumer is simulated
  in Go (`tokensocket.ResolveToken`, same request bytes and limits
  as `_resolve_secret`). The first real `gh api` inside a sandbox
  is still to be run — see §5's proof checklist.
- **No live Northflank adapter.** `POST /v1/sandbox/create` with
  `adapter: "northflank"` is still a stub (records the session,
  returns the configured egress proxy URL). Provisioning stays
  Omnigent's job in this slice.
- **Egress bypass unverified** (direct IP, DNS, IPv6) against a
  real Northflank cluster — do not claim the provider proxy is
  the only egress path yet.

## 8. Verification (this branch)

- `gofmt` clean, `go vet` clean.
- `go test ./... -count=1 -race` green (live Postgres tests need a
  fresh DB per run — see `docs/postgres.md`).
- `./scripts/verify.sh` green (47 checks).
- `docker compose config` validates (compose untouched by this
  slice, except the `Dockerfile` now also builds `token-socket` —
  the image build itself cannot run in this VM: containers cannot
  start here, runc `setns`).

## 9. Blocked on Yong

- **B1.** Northflank project/cluster: where the services live, the
  internal hostname of the `aip` service, and whether the sandbox
  network policy allows only the AIP gateway + Omnigent server.
- **B2.** GitHub OAuth app credentials (Client ID/secret) for the
  broker's callback URL.
- **B3.** Where the Omnigent server runs, and whether `token-socket`
  can share a volume with it for the per-session socket (or must
  reach it another way).
- **B4.** `POST /v1/agents` (branch `feature-register-agent`) still
  to land — the slice uses the seeded/stored agent; the lifecycle
  in `docs/omnigent-integration.md` §5 assumes the endpoint.
- **B5.** Who runs the first live proof (§5 checklist): the first
  real `gh api` in a sandbox, and the first real Northflank deploy.
