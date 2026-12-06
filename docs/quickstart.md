# Quickstart — 10 minutes, no prior context

You can go from nothing to a working Agentic Identity Platform in about
ten minutes. This page is the whole path: start the server, log in,
exchange a grant for a short-lived token, make a gateway call, and verify
the audit chain. Everything here was run against the real v1.4.0 server
binary; the exact responses are shown.

**Pick your install first** (details in [README](../README.md#install-options)):

| Path | Command | Best for |
|---|---|---|
| Docker image | `docker run -p 8080:8080 ghcr.io/tohyongcheng/agentic-identity-platform:1.4.0` | Trying it with no Go toolchain |
| Docker Compose | `docker compose up --build` | Laptop or single server, with Postgres + Jaeger |
| Laptop binary | `go build -o /tmp/aip-server ./cmd/server` then run it (below) | No Docker at all |
| Helm | `helm install aip deploy/helm/agentic-identity-platform` | Kubernetes / BYOC |
| Hosted demo | https://agentic-identity-platform-production.up.railway.app | Looking, not running — demo only, see below |

The image `ghcr.io/tohyongcheng/agentic-identity-platform:1.4.0` is
published by the GitHub Actions release workflow when the `v1.4.0` tag
is pushed (multi-arch amd64/arm64, cosign-signed, SBOM + SLSA
provenance on the [Releases](https://github.com/tohyongcheng/agentic-identity-platform/releases)
page). If the tag has not been published yet, use Docker Compose or the
laptop binary — both are in this repo and need no registry.

> **Demo warning.** The Railway demo and every command below that uses
> `AIP_DEV_LOGIN=true` are for evaluation only. Dev login lets anyone
> log in as any seeded user with no password. Never run dev login on a
> shared or public server — see [Security](security.md).

## Step 0 — prerequisites

- Docker **or** Go 1.24+ (for the laptop binary path).
- `curl`. Nothing else.

## Step 1 — start the server (laptop binary path)

```sh
git clone https://github.com/tohyongcheng/agentic-identity-platform
cd agentic-identity-platform
go build -o /tmp/aip-server ./cmd/server

# Local mode: localhost only, personal tenant, demo data seeded.
AIP_DATA_DIR=/tmp/aip-data AIP_DEV_LOGIN=true \
  /tmp/aip-server --mode=local --addr=127.0.0.1:8080
```

Or with Docker Compose (Postgres + Jaeger included):

```sh
docker compose up --build
# http://localhost:8080/ui
```

Or with the published image:

```sh
docker run -p 8080:8080 \
  -e AIP_MODE=server -e AIP_DEV_LOGIN=true \
  ghcr.io/tohyongcheng/agentic-identity-platform:1.4.0
```

## Step 2 — check it is up

```sh
curl -s http://127.0.0.1:8080/healthz
```

Expected (version is `1.4.0` on main):

```json
{"mode":"local","status":"ok","version":"1.4.0", ...}
```

Open http://127.0.0.1:8080/ui in a browser — click **Dev login** and log
in as `admin@acme.example`. That is the seeded demo tenant admin.

## Step 3 — log in and exchange a grant

Save the session cookie, then exchange the seeded demo grant
(`grt_demo`, user `usr_user`, agent `agt_demo`, permission
`repo:read`, service `api.github.com`) for a 5-minute token:

```sh
# Login (dev) and save the session cookie
curl -s -c cookies.txt -H 'Content-Type: application/json' \
  -d '{"email":"admin@acme.example"}' \
  http://127.0.0.1:8080/auth/dev-login

# Exchange the demo grant for a short-lived token (demo provider)
curl -s -b cookies.txt -H 'Content-Type: application/json' \
  -d '{"grant_id":"grt_demo","audience":"api.github.com","tool":"http.fetch","session_id":"ses_demo"}' \
  http://127.0.0.1:8080/v1/exchange
```

Expected:

```json
{"access_token":"demo_at_api.github.com_…","token_type":"Bearer","expires_in":300,
 "audience":"api.github.com","provider":"demo","demo":true,
 "effective_permissions":["repo:read"]}
```

The token is labelled `demo_at_…` — it is a demo token, never a real
provider token. It expires in 300 seconds. No refresh token is ever
returned.

## Step 4 — make a gateway call

The gateway injects the token upstream and redacts it from the
response. The agent never holds the token; it only ever sees the
placeholder `oa_cred_demo_xxx`.

```sh
curl -s -b cookies.txt -H 'Content-Type: application/json' \
  -d '{"grant_id":"grt_demo","agent_id":"agt_demo","session_id":"ses_demo",
       "audience":"api.github.com","method":"GET","url":"https://api.github.com/",
       "tool":"http.fetch","placeholder":"oa_cred_demo_xxx"}' \
  http://127.0.0.1:8080/v1/gateway/call
```

Expected (the 401 is correct — the demo token is not a real GitHub
token, so GitHub refuses it; the point is the call went through the
gateway, the token was injected, and the response contains no token):

```json
{"body":"{\r\n  \"message\": \"Bad credentials\",\r\n  \"documentation_url\": \"https://docs.github.com/rest\",\r\n  \"status\": \"401\"\r\n}","demo":true,"status":401}
```

Two fields are required and easy to forget: `agent_id` and
`audience`. Without `audience` the call fails with
`exchange_denied: audience_not_granted`.

## Step 5 — see a high-impact call step up

`email.send` is a high-impact tool in the demo policy. It does not
execute — it asks a human:

```sh
curl -s -b cookies.txt -H 'Content-Type: application/json' \
  -d '{"grant_id":"grt_demo","audience":"api.github.com","tool":"email.send","session_id":"ses_demo"}' \
  http://127.0.0.1:8080/v1/exchange
```

Expected — HTTP 202, not an error:

```json
{"approval_id":"apr_…","reason":"high-impact tool requires human approval","step_up_required":true}
```

Approve it in the UI (**Approvals** tab) or with
`POST /v1/approvals/{id}/approve`, then retry the original call with
`"approval_id":"apr_…"` — it resumes exactly once. See
[Approvals](approvals.md).

## Step 6 — revoke, then verify the audit chain

```sh
# Revoke the grant
curl -s -b cookies.txt -H 'Content-Type: application/json' \
  -d '{"kind":"grant","id":"grt_demo","reason":"quickstart cleanup"}' \
  http://127.0.0.1:8080/v1/revoke
# → {"revoked":1}

# The next exchange must fail
curl -s -b cookies.txt -H 'Content-Type: application/json' \
  -d '{"grant_id":"grt_demo","audience":"api.github.com","tool":"http.fetch","session_id":"ses_demo"}' \
  http://127.0.0.1:8080/v1/exchange
# → {"error":"exchange_denied","message":"grant_revoked"}

# Verify the hash-chained audit log for the demo tenant
curl -s -b cookies.txt "http://127.0.0.1:8080/v1/audit/verify?tenant_id=tnt_demo"
# → {"verified":true,"count":…,"head":"…","tenant_id":"tnt_demo"}
```

## What you just proved

- The broker mints short-lived, audience-bound tokens; refresh tokens
  never leave it.
- The gateway injects the token only for an allowed destination and
  redacts it from responses.
- High-impact calls need a human.
- Revocation is immediate, and the audit log is hash-chained and
  verifiable.

## One gotcha worth knowing early

**Policies are conjunctive.** Every policy that applies to a call must
allow it — a second policy can only narrow the first, never widen it.
If you add a policy that allows only `api.github.com`, a gateway call
to `httpbin.org` will be denied even though the demo policy allows it
(`policy_denied: destination not in policy allow-list`). This is
intended; see [PDP](pdp.md).

## Next steps

- [First agent](tutorials/first-agent.md) — register an agent, a grant
  and a policy end to end.
- [First OAuth grant](tutorials/first-oauth-grant.md) — connect a real
  GitHub/Google/Slack account instead of the demo provider.
- [Configuration](configuration.md) — every env var, and what to set
  for production.
- [API reference](api.md) — all 65 endpoints.
- [Security](security.md) — threat model, and what is not a security
  boundary.
