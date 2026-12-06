# Tutorial: your first OAuth grant (real provider, not demo)

The quickstart uses the demo provider (`demo_at_…`). This tutorial
replaces it with a real GitHub account, so an exchange mints a real
GitHub token — still short-lived, still audience-bound, still never
held by the agent.

Prerequisites: a running server (see [Quickstart](../quickstart.md))
and a GitHub account. No code changes are needed.

## 1. Create a GitHub OAuth app

GitHub → Settings → Developer settings → OAuth Apps → New OAuth App:

- **Homepage URL:** `http://localhost:8080` (or your server's URL)
- **Authorization callback URL:** must exactly match
  `AIP_OAUTH_REDIRECT_URL` below, e.g.
  `http://localhost:8080/auth/oauth/callback`

Note the **Client ID** and generate a **Client Secret**.

Google and Slack follow the same shape — see
[OAuth providers](../oauth-providers.md) for their callback and scope
notes. Google needs `access_type=offline` + `prompt=consent` so a
refresh token is issued (Google only returns one on first consent).

## 2. Configure the server

```sh
AIP_OAUTH_REDIRECT_URL=http://localhost:8080/auth/oauth/callback
AIP_GITHUB_CLIENT_ID=<your client id>
AIP_GITHUB_CLIENT_SECRET=<your client secret>
```

Restart the server. A provider is registered only when both its ID
and secret are set. If they are missing, exchange fails loudly with
`oauth provider github not configured` — the demo provider is never
silently substituted for a real provider's audience.

## 3. Connect your account (user flow)

Logged in (dev login is fine for this tutorial), open in a browser:

```
GET /auth/connect?provider=github
```

The server redirects to GitHub with PKCE S256; the state and code
verifier live in HttpOnly cookies, never in a URL. Authorise the app.
GitHub redirects back to:

```
GET /auth/oauth/callback?provider=github&code=…&state=…
```

The server checks the state against the cookie (CSRF), exchanges the
code for a refresh token, and encrypts it into a `Connection`
immediately (AES-256-GCM). **The refresh token is never returned to
the client or to an agent.** Re-authorising rotates the refresh token
in place on the existing Connection. You are redirected to `/ui`.

Verify the connection exists (metadata only — no token is shown):

```sh
curl -s -b cookies.txt http://127.0.0.1:8080/v1/connections
```

```json
{"connections":[{"id":"con_…","tenant_id":"tnt_demo","user_id":"usr_admin",
 "provider":"github","scopes":["repo:read","read:user"],"created_at":"…"}],
 "next_cursor":""}
```

## 4. Create a grant for the real provider

```sh
curl -s -b cookies.txt -H 'Content-Type: application/json' \
  -d '{"agent_id":"agt_demo","permission_set":"Read GitHub issues",
       "permissions":["repo:read"],"services":["api.github.com"]}' \
  http://127.0.0.1:8080/v1/grants
```

## 5. Exchange — a real token, still short-lived

```sh
curl -s -b cookies.txt -H 'Content-Type: application/json' \
  -d '{"grant_id":"<GRANT_ID>","audience":"api.github.com",
       "tool":"http.fetch","session_id":"ses_demo"}' \
  http://127.0.0.1:8080/v1/exchange
```

The audience routes the provider: `api.github.com` /
`*.github.com` → GitHub, `*.googleapis.com` / `gmail` → Google,
`slack.com` → Slack. Expected shape (values differ — this is a real
token, so it is not shown here in full):

```json
{"access_token":"gho_…","token_type":"Bearer","expires_in":300,
 "audience":"api.github.com","provider":"github",
 "effective_permissions":["repo:read"]}
```

No `demo: true` field, no `demo_at_…` prefix. The token still
expires in 300 seconds and is bound to `api.github.com`.

## 6. Revoke — including upstream

```sh
curl -s -b cookies.txt -H 'Content-Type: application/json' \
  -d '{"kind":"grant","id":"<GRANT_ID>","reason":"tutorial done"}' \
  http://127.0.0.1:8080/v1/revoke
```

Revoking a grant also revokes the refresh token at the provider,
best-effort and audited per grant (`provider_revoke` allow/deny):
GitHub `DELETE /applications/{client_id}/token`, Google
`POST oauth2.googleapis.com/revoke`, Slack `POST auth.revoke`.
A provider failure never fails the local revoke — the local state is
what the platform enforces.

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `oauth provider github not configured` | `AIP_GITHUB_CLIENT_ID` / `AIP_GITHUB_CLIENT_SECRET` not both set, or the server was not restarted after setting them. |
| Callback fails with a state error | The `AIP_OAUTH_REDIRECT_URL` does not exactly match the callback URL registered in the GitHub OAuth app, or cookies were blocked. |
| Exchange returns a `demo_at_…` token | The audience did not map to a real provider — check the grant's `services` and the audience you passed. |
| Google gives no refresh token | Google only returns one on first consent — the platform requests `access_type=offline` + `prompt=consent`; revoke the app's access in Google and reconnect. |
