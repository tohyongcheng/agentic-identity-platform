# Tutorial: your first agent

Follow [Quickstart](../quickstart.md) first — this tutorial starts from a
running local server with dev login on, and the session cookie saved
as `cookies.txt`.

You will: use the seeded demo agent, create a grant for it, create a
policy, exchange for a token, and make a gateway call. Every command
was run against the real v1.4.0 server; expected responses are shown.

## 1. Look at the seeded demo agent

Agents have **no REST create endpoint in v1.4.0** — they are seeded
by the server (or registered through the store by an operator). The
demo tenant ships one agent:

```sh
curl -s -b cookies.txt http://127.0.0.1:8080/v1/agents
```

```json
{"agents":[{"id":"agt_demo","tenant_id":"tnt_demo","team_id":"team_demo",
 "name":"code-reviewer","spiffe_id":"spiffe://acme.example/agents/code-reviewer",
 "owner_user_id":"usr_user","capabilities":["repo:read"],"suspended":false,
 "attest_endpoint":"","created_at":"…"}],"next_cursor":""}
```

Use `agt_demo` for this tutorial, or register your own with `POST /v1/agents`
(`name` required, unique per tenant; optional `description`, `team_id`,
`owner_user_id`, `spiffe_id`, `attest_endpoint`).

## 2. Create a grant

A grant is a human delegating a named permission set to a specific
agent, for specific services, with an expiry. The user creating it is
the grant's owner.

```sh
curl -s -b cookies.txt -H 'Content-Type: application/json' \
  -d '{"agent_id":"agt_demo","permission_set":"Read GitHub issues",
       "permissions":["repo:read"],"services":["api.github.com"],
       "expires_in_days":90}' \
  http://127.0.0.1:8080/v1/grants
```

```json
{"id":"grt_…","tenant_id":"tnt_demo","user_id":"usr_admin","agent_id":"agt_demo",
 "permission_set":"Read GitHub issues","permissions":["repo:read"],
 "services":["api.github.com"],"expires_at":"…","revoked":false,"created_at":"…"}
```

Save the `id` — it is your `GRANT_ID` for the rest of the tutorial.
Note the grant belongs to the logged-in user (`usr_admin` here);
a grant can only be exchanged by its owner, and only for the agent
named in it.

## 3. Create a policy

Policies decide, per call, whether a tool may run against a
destination. The demo tenant already has one policy (`pol_demo`:
`http.fetch` allowed to `api.github.com` and `httpbin.org`,
`email.send`/`money.spend`/`repo.delete` high-impact). Add your own:

```sh
curl -s -b cookies.txt -H 'Content-Type: application/json' \
  -d '{"name":"github-read","allowed_tools":["http.fetch"],
       "allowed_hosts":["api.github.com"]}' \
  http://127.0.0.1:8080/v1/policies
```

```json
{"id":"pol_…","tenant_id":"tnt_demo","name":"github-read",
 "allowed_tools":["http.fetch"],"allowed_hosts":["api.github.com"],
 "max_calls_per_session":0,"enabled":true}
```

**Conjunctive rule — read this before you are surprised by it.**
Every policy that applies to a call must allow it. A policy can only
narrow, never widen. The policy you just created allows only
`api.github.com`, so from now on a gateway call to `httpbin.org`
will be denied (`policy_denied: destination not in policy
allow-list`) even though the demo policy allows it. If you want
`httpbin.org` back, delete or widen this policy — or start from a
fresh data directory.

## 4. Exchange the grant

```sh
curl -s -b cookies.txt -H 'Content-Type: application/json' \
  -d '{"grant_id":"<GRANT_ID>","audience":"api.github.com",
       "tool":"http.fetch","session_id":"ses_demo"}' \
  http://127.0.0.1:8080/v1/exchange
```

```json
{"access_token":"demo_at_api.github.com_…","token_type":"Bearer","expires_in":300,
 "audience":"api.github.com","provider":"demo","demo":true,
 "effective_permissions":["repo:read"]}
```

`effective_permissions` is the intersection of the user's authority
and the agent's capabilities. The token lives 5 minutes and is bound
to `api.github.com` — it is useless anywhere else.

## 5. Make a gateway call

```sh
curl -s -b cookies.txt -H 'Content-Type: application/json' \
  -d '{"grant_id":"<GRANT_ID>","agent_id":"agt_demo","session_id":"ses_demo",
       "audience":"api.github.com","method":"GET","url":"https://api.github.com/",
       "tool":"http.fetch","placeholder":"oa_cred_demo_xxx"}' \
  http://127.0.0.1:8080/v1/gateway/call
```

The gateway mints a fresh token for this one call, injects it
upstream, and redacts it from the response. The agent only ever sees
`oa_cred_demo_xxx`. Expected (401 is correct — the demo token is not
a real GitHub token):

```json
{"body":"{\r\n  \"message\": \"Bad credentials\", …}","demo":true,"status":401}
```

## 6. Revoke and confirm

```sh
curl -s -b cookies.txt -H 'Content-Type: application/json' \
  -d '{"kind":"grant","id":"<GRANT_ID>","reason":"tutorial done"}' \
  http://127.0.0.1:8080/v1/revoke
# → {"revoked":1}
```

The next exchange for that grant returns
`{"error":"exchange_denied","message":"grant_revoked"}`.

## What to read next

- [First OAuth grant](first-oauth-grant.md) — replace the demo
  provider with a real GitHub account.
- [Approvals](../approvals.md) — what happens when a call steps up.
- [PDP](../pdp.md) — how policies compose, and the OPA/Cedar options.
- [Tool registry](../tool-registry.md) — registering tools with a
  description hash so a tampered tool description is refused.
