# Real OAuth providers (v0.3)

The demo provider (`demo_at_…`) is still the default for the seeded
demo connection, and it is clearly labelled as a demo. For real
work, configure one or more real OAuth 2.0 providers. Each provider
is registered only when its client credentials are present; an
unconfigured provider is never silently replaced by the demo
provider — an exchange for a real provider's audience fails loudly
with `oauth provider <name> not configured`.

## Providers

| Provider | Scopes (default) | Notes |
|---|---|---|
| GitHub | `repo:read`, `read:user` | `https://github.com/login/oauth/*` |
| Google | `openid`, `email`, `profile` | `access_type=offline` + `prompt=consent` so a refresh token is issued (Google only returns one on first consent) |
| Slack | `channels:read`, `chat:write` | `https://slack.com/oauth/v2/*` |

## Configuration

```sh
AIP_OAUTH_REDIRECT_URL=http://localhost:8080/auth/oauth/callback
AIP_GITHUB_CLIENT_ID=<id>
AIP_GITHUB_CLIENT_SECRET=<secret>
AIP_GOOGLE_CLIENT_ID=<id>
AIP_GOOGLE_CLIENT_SECRET=<secret>
AIP_SLACK_CLIENT_ID=<id>
AIP_SLACK_CLIENT_SECRET=<secret>
```

Create the OAuth app at the provider first (GitHub: Settings →
Developer settings → OAuth Apps; Google: Cloud Console → APIs &
Services → Credentials; Slack: api.slack.com → Your Apps) with the
authorization callback URL set to `AIP_OAUTH_REDIRECT_URL`.

## Connect flow (user)

1. Logged-in user: `GET /auth/connect?provider=github`
   (or `google` / `slack`). The server redirects to the provider
   with PKCE S256 (`code_challenge_method=S256`); the state and
   code verifier live in HttpOnly cookies, never in a URL.
2. Provider: `GET /auth/oauth/callback?provider=github&code=…&state=…`.
   The state is checked against the cookie (CSRF). The code is
   exchanged for a refresh token, which is encrypted into a
   `Connection` immediately (AES-256-GCM, see `docs/vault.md`) and
   never returned to the client or to an agent. Re-authorising
   rotates the refresh token in place on the existing Connection.
3. The user is redirected to `/ui`.

## Exchange routing (agent)

`POST /v1/exchange` picks the provider from the audience:

- `api.github.com` / `*.github.com` → `github`
- `*.googleapis.com`, `gmail`, `google` → `google`
- `slack.com` → `slack`
- anything else → the user's first connection for that user; if
  that connection is a demo connection, the demo provider mints a
  clearly-labelled `demo_at_…` token.

If the audience maps to a real provider but that provider is not
registered, the exchange fails with `oauth provider <name> not
configured`. A demo token is never presented as a real provider
token. A deprovisioned user (SCIM, see `docs/idp.md`) can never
exchange, even with a live grant.

## What is NOT done yet

- No live API calls are made to the providers except the token
  endpoints (refresh-token grant and authorization-code grant).
  Token revocation at the provider (e.g. GitHub's
  `DELETE /applications/{client_id}/token`) is not called on
  revoke — the platform revokes the grant/connection locally.
  That is a v0.4 item.
- Provider token scopes are the defaults above; per-grant scope
  narrowing beyond the grant's permission set is a v0.4 item.
- No paid tiers are involved: GitHub/Google/Slack OAuth are free
  for this use, and the platform code is Apache 2.0.
