# API reference (v1.4)

Full machine-readable spec: [`openapi.yaml`](../openapi.yaml)
(OpenAPI 3.1, **65 paths**). CI validates that it parses and has at
least 40 paths — the spec is hand-maintained, so the check catches
drift into invalid YAML. This page is the human guide to that spec:
auth, errors, pagination, idempotency, and every endpoint grouped by
purpose. If this page and `openapi.yaml` disagree, the spec wins —
please file an issue.

Base URL: `http://localhost:8080` (local) or your server's URL.
All `/v1/*` endpoints are JSON in, JSON out.

## Authentication

Most endpoints need a session cookie from login:

```sh
# Dev login (only when AIP_DEV_LOGIN=true — demo/evaluation only)
curl -s -c cookies.txt -H 'Content-Type: application/json' \
  -d '{"email":"admin@acme.example"}' http://localhost:8080/auth/dev-login

# Then pass -b cookies.txt on every call.
```

Production login is OIDC: `GET /auth/login?provider=entra|okta|google|generic`
→ IdP → `GET /auth/callback`. See [IdP](idp.md).

- `/healthz` needs no auth.
- `POST /v1/signals/idp/{provider}` and `POST /v1/signals/receive`
  need no session auth — the signed Security Event Token is the auth.
- `POST /v1/audit/sync` needs the sync token or gateway key.
- `GET /.well-known/agent-card.json` is public (it only serves cards
  that still verify).

## Roles (RBAC)

Tenant Admin, SecOps, Team Admin, Agent Owner, User, Auditor.
Enforcement is per endpoint; a few rules that surprise people:

- **Users see only their own grants** (and only their own connection
  metadata). Cross-tenant reads are 404, not 403 — the server does
  not confirm the other tenant's objects exist.
- Key rotation, shredding, secret rotation/revoke-all, audit prune
  and export-now are Tenant Admin / SecOps only.
- Approvals: you can never approve your own request; critical
  actions need two distinct approvers.
- `POST /v1/tools` is Admin / SecOps / Team Admin.

## Errors

Every error is `{"error": "<code>", "message": "<human text>"}` with
an HTTP status. Common codes:

| Status | `error` | Meaning |
|---|---|---|
| 400 | `bad_request` | Malformed body, missing required field (`agent_id required`). |
| 401 | `unauthenticated` | No (or expired) session. |
| 403 | `forbidden` | Role not permitted for this operation. |
| 403 | `exchange_denied` | Broker refused: `grant_revoked`, `audience_not_granted`, `session_revoked`, `user_deprovisioned`, `attestation_failed`, `oauth provider <name> not configured`. |
| 403 | `policy_denied` | PDP refused: `destination not in policy allow-list`, `tool not in policy allow-list`. |
| 403 | `description_mismatch` / `description_required` / `tool_revoked` | Tool registry hash check failed (see [Tool registry](tool-registry.md)). |
| 404 | — | Not found, or cross-tenant (deliberately indistinguishable). |
| 409 | `verified:false` | Audit chain broken — `GET /v1/audit/verify` names the first broken link. Also duplicate tool name on register. |
| 409 | `approval_already_consumed` / already decided | Approvals: 409 already decided, 410 expired. |
| 410 | — | Expired approval; revoked agent card. |
| 429 | `rate_limit` | Token-bucket breach; response carries `Retry-After`. |
| 501 | — | Not configured (no attestor, no peer token, SCIM not configured). |
| 502 | `attestation_failed` / adapter not configured | Upstream/adapter failure. |

## Step-up (202)

A high-impact call does not fail — it returns **HTTP 202**
`{"step_up_required":true,"approval_id":"apr_…","reason":"…"}`.
Approve it (`POST /v1/approvals/{id}/approve`), then retry the
original call with `"approval_id":"apr_…"`. The approval is consumed
on first use — a second resume is refused. See [Approvals](approvals.md).

## Cursor pagination

Every list endpoint accepts `?limit=` (default 50, clamped 1–200)
and `?cursor=` (opaque, base64url of the last seen ID) and returns
`next_cursor` (omitted/empty on the last page). Lists are in a
stable order (ID-sorted, except audit which is newest-first and
pages within its 200-event window). A client walking pages sees
each row exactly once even as the list grows.

List endpoints: `/v1/tenants`, `/v1/teams`, `/v1/agents`,
`/v1/grants`, `/v1/connections`, `/v1/policies`, `/v1/audit`,
`/v1/sessions`, `/v1/revocations`, `/v1/permission-sets`,
`/v1/policy-tools`, `/v1/approvals`, `/v1/tokens/exceptions`,
`/v1/tools`, `/v1/signals`.

## Idempotency keys

`POST /v1/exchange` and `POST /v1/mint` accept an `Idempotency-Key`
header. A retry with the same key, endpoint and tenant returns the
stored 200 response byte-identically (header
`X-Idempotency-Replayed: true`) instead of minting a second token
or lease. Only 200s are stored; step-up 202s and errors are never
replayed. Keys live 24h; the store caps at 10,000 entries (oldest
evicted first).

**Shared store (v1.1/v1.2):** with `DATABASE_URL` set, the store is
Postgres (`idempotency_keys`, first-writer-wins, 24h TTL, expired
rows pruned on write, 10,000-row cap) and a retry that lands on a
*different* replica replays byte-identically instead of minting
again. In local mode (no Postgres) the store is still in-process
memory. A Postgres backend error is fail-open on replay only: the
call proceeds and mints normally (see [HA](ha.md)).

## Endpoints

### Health and local status

| Endpoint | What it is |
|---|---|
| `GET /healthz` | Liveness: `{status:"ok", mode, version, observability}`. No auth. |
| `GET /v1/local/status` | Laptop mode status: keychain backend actually in use, data dir. |

### Broker — exchange, mint, revoke

| Endpoint | What it is |
|---|---|
| `POST /v1/exchange` | Exchange a grant for a 5-minute, audience-bound access token (RFC 8693-style). Body: `grant_id`, `audience`, `tool`, `session_id`, optional `approval_id`, `act_chain`. Response: `access_token`, `token_type:"Bearer"`, `expires_in:300`, `audience`, `provider`, `demo` (demo provider only), `effective_permissions`. |
| `POST /v1/mint` | Mint a machine-secret lease. Response includes `lease_id` and `value` — **the value is shown once and is not persisted**. |
| `POST /v1/revoke` | Cascading revoke. Body: `kind` (`grant` / `session` / `agent` / `user`), `id`, `reason`. Response: `{revoked:<count>}`. Also revokes at the OAuth provider, best-effort (v1.2). |
| `GET /v1/rate-limits` | Current rate-limit ceilings (Admin/SecOps). |
| `POST /v1/tokens/exception` | Issue an exception token (CLI/SDK path): 5–15 min TTL, narrowed scopes, justification + review date required, DPoP-bound when `public_key_x` is supplied. Token returned once, never stored (SHA-256 hash only). |
| `GET /v1/tokens/exceptions` | List exception tokens. |
| `POST /v1/tokens/exceptions/{id}/revoke` | Revoke one. |
| `POST /v1/tokens/exceptions/{id}/verify-proof` | Verify a DPoP proof against a token. |

### Gateway

| Endpoint | What it is |
|---|---|
| `POST /v1/gateway/call` | One tool call through PDP → broker → gateway. Body: `grant_id`, `agent_id`, `session_id`, `audience`, `method`, `url`, `tool`, `placeholder`, optional `approval_id`, `arguments`, `description`, `input_schema`. The gateway injects the token upstream and redacts it from the response; the caller only ever sees the placeholder. `agent_id` and `audience` are both required — without `audience` you get `exchange_denied: audience_not_granted`. |
| `POST /mcp` | MCP gateway — JSON-RPC 2.0 (`initialize`, `ping`, `tools/list`, `tools/call`). Same PDP → broker → gateway path as REST, no bypass. |
| `POST /a2a` | A2A gateway — JSON-RPC 2.0 `message/send` only. Same path. |

See [MCP/A2A](mcp-a2a.md).

### Approvals (step-up)

| Endpoint | What it is |
|---|---|
| `GET /v1/approvals` | Role-scoped approvals inbox. |
| `GET /v1/approvals/{id}` | One approval (pending record: agent, user, grant, session, tool, destination, redacted arguments, reason, 15-min expiry). |
| `POST /v1/approvals/{id}/approve` | Approve (no self-approval; critical actions need two distinct approvers). |
| `POST /v1/approvals/{id}/deny` | Deny — one denial ends it, even for two-approver actions. |

See [Approvals](approvals.md).

### Tenants, teams, agents, grants, connections, policies

| Endpoint | What it is |
|---|---|
| `GET /v1/tenants`, `POST /v1/tenants` | List / create tenant (Tenant Admin / SecOps). Create accepts `max_delegation_depth` (default 3, clamped 1–10). |
| `PUT /v1/tenants/{id}` | Update a tenant. |
| `GET /v1/teams`, `POST /v1/teams` | List / create team. |
| `GET /v1/agents`, `POST /v1/agents` | List / create agent in your tenant. Create: `name` (required, unique per tenant), `description`, `team_id`, `owner_user_id` (defaults to the caller), `spiffe_id` (validated when present), `attest_endpoint` (http(s) URL). Roles: Tenant Admin, SecOps, Team Admin, Agent Owner (for themselves only); other roles 403. A supplied team or owner must belong to your tenant; duplicate name → 409. Creation is audited as `agent_created`. |
| `GET /v1/grants`, `POST /v1/grants` | List (users see only their own) / create grant. Create: `agent_id` (required), `permission_set`, `permissions`, `services`, `expires_in_days` (default 90). |
| `GET /v1/connections`, `POST /v1/connections` | List (refresh tokens never exposed) / connect account. Create stores the refresh token encrypted; it is never returned. |
| `GET /v1/policies`, `POST /v1/policies` | List / create policy. Policies are conjunctive: every applicable policy must allow a call. |
| `GET /v1/sessions`, `GET /v1/sessions/{id}` | Stored session records, tenant-scoped. Cross-tenant reads are 404. |
| `GET /v1/revocations` | Revocation log (audit events with action `revoke` / `secret_revoke_all`), chronological. |
| `GET /v1/permission-sets` | Distinct permission sets from grants, with `grant_count`. |
| `GET /v1/policy-tools` | Distinct tools named in policies. **Derived view, not the signed tool registry** — see below. |

### Per-team policy

`Policy` gains `team_id` and `max_calls_per_day`:

- A policy with `team_id` set applies only to calls from that
  team; a tenant policy (`team_id` empty) applies to every team.
- Evaluation is conjunctive across all applicable policies, so a
  team policy can only **narrow** a tenant policy, never widen it.
- `max_calls_per_day` caps successful exchanges per day for the
  policy's scope. Denied and stepped-up calls never consume quota.
  A resumed (approved) step-up call is still quota-checked.
- Quota counters are shared in Postgres in server mode
  (`quota_counts`, atomic reserve — see [HA](ha.md)) and reset at
  UTC midnight; in local mode they are in-process and a restart
  resets the day's counts.

### Keys and secrets

| Endpoint | What it is |
|---|---|
| `POST /v1/keys/rotate` | Rotate keys (Tenant Admin / SecOps): `kind=team-dek` rotates a team's DEK, `kind=master` re-wraps every DEK under a new master key — no restart; key material never returned or logged. |
| `POST /v1/keys/shred` | Crypto-shred keys: `scope=team|tenant` — every ciphertext under that scope becomes permanently undecryptable. |
| `POST /v1/secrets/rotate` | Rotate a named secret (Tenant Admin / SecOps) — response has name + version only, never a value. |
| `POST /v1/secrets/revoke-all` | Break-glass: revoke every lease/secret for the caller's tenant. |

See [Secrets](secrets.md).

### Audit

| Endpoint | What it is |
|---|---|
| `GET /v1/audit` | Audit log, newest first, hash-chained per tenant. |
| `GET /v1/audit/verify?tenant_id=…` | Verify a tenant's audit hash chain: 200 `{verified:true, head, count}`, 409 `verified:false` naming the first broken link. Non-admins are forced onto their own tenant. |
| `POST /v1/audit/prune` | Retention prune (Admin/SecOps) — deletes events older than retention; an anchor is kept so the chain still verifies. |
| `POST /v1/audit/export-now` | Re-export chained audit events to the configured SIEM sink(s). |
| `POST /v1/audit/sync` | Audit sync receive — batch from a local instance, deduped by event ID; incoming hashes verified standalone, tampered events rejected. |
| `POST /v1/audit/sync-now` | Push queued local events to the team server now. |
| `GET /v1/audit/sync/status` | Sync status: configured, pending count, last error. |

See [Audit](audit.md) and [Audit sync](audit-sync.md).

### Attestation

| Endpoint | What it is |
|---|---|
| `POST /v1/attest` | Attest an agent workload (Tenant Admin / SecOps). Returns attestation without SVID raw material; 501 when no attestor is configured, 502 when attestation fails. |
| `POST /v1/attest/remote` | Peer attestation — attest a workload on this host for a peer AIP server; bearer token; returns attestation without SVID bytes. |

See [Attestation](attestation.md).

### Sandboxes and adapters

| Endpoint | What it is |
|---|---|
| `GET /v1/adapters` | Sandbox adapter capability profiles. |
| `POST /v1/sandbox/create` | Create a sandbox session via an adapter; 502 when the adapter is not configured or fails. |
| `DELETE /v1/sandbox/{session_id}` | Destroy a sandbox session. |

### Auth, OIDC, OAuth, SCIM

| Endpoint | What it is |
|---|---|
| `POST /auth/dev-login` | Dev login — only when `AIP_DEV_LOGIN=true`. |
| `GET /auth/login?provider=…` | OIDC login redirect (`entra` \| `okta` \| `google` \| `generic`). |
| `GET /auth/callback` | OIDC callback. |
| `GET /v1/me` | Current user. |
| `GET /auth/connect?provider=…` | OAuth connect — redirect a logged-in user to a real provider (`github` \| `google` \| `slack`), PKCE S256. |
| `GET /auth/oauth/callback` | OAuth callback — exchanges the code for a refresh token, encrypts it into a Connection, never returns it. |
| `GET /scim/v2/Users`, `POST /scim/v2/Users` | SCIM 2.0 list (filter `userName eq` only) / create User. Bearer token; 503 when SCIM is not configured. |
| `GET/PUT/PATCH/DELETE /scim/v2/Users/{id}` | Get / replace / patch / deprovision User. `PATCH active=false` and DELETE deprovision — never hard-delete — and cascade revocation. |
| `GET/POST /scim/v2/Groups` | SCIM Groups, backed by Teams. |
| `GET /scim/v2/ServiceProviderConfig` | Honest config: patch + filter supported; bulk, ETag, sort unsupported. |

See [IdP](idp.md) and [OAuth providers](oauth-providers.md).

### Revocation signals (SSF/CAEP)

| Endpoint | What it is |
|---|---|
| `POST /v1/signals/receive` | SSF/CAEP receiver — one signed SET (RFC 8417, HS256), verified and applied idempotently. 202 `{accepted, event_type, subject, latency_ms, over_target}`; 401 bad signature / no secret configured. |
| `POST /v1/signals/idp/{provider}` | IdP CAEP receiver — one RS256-signed SET from Entra / Okta / Google, verified against its JWKS. 202, `applied:false` when the subject is unknown; 401 when the provider is not configured. |
| `GET /v1/signals/latency` | Propagation latency stats vs the 10s target (Tenant Admin / SecOps / Auditor). |
| `GET /v1/signals` | Recent SSF/CAEP events, newest first. |

See [Revocation](revocation.md).

### Tool registry and signed agent cards

| Endpoint | What it is |
|---|---|
| `GET /v1/tools`, `POST /v1/tools` | List / register a tool. The platform computes the description hash (SHA-256 of name + description + input schema) — callers never supply it. Duplicate name → 409. |
| `GET /v1/tools/{id}` | Get one tool. |
| `POST /v1/tools/{id}/revoke` | Revoke a tool; revoked tools can never be called again, and revoked names cannot be re-registered. |
| `GET/POST /v1/agents/{id}/card` | Get / issue a signed Ed25519 A2A agent card. Only served if it still verifies. |
| `POST /v1/agents/{id}/card/revoke` | Revoke a card; revocation survives restart; re-issuing clears it. |
| `GET /.well-known/agent-card.json?agent_id=…` | Public signed agent card (A2A discovery). |

See [Tool registry](tool-registry.md).

### IdP CAEP receiver (v1.2)

`POST /v1/signals/idp/{provider}` — accepts a signed Security
Event Token pushed by an identity provider acting as an SSF
transmitter (Entra, Okta, Google). The SET is RS256-signed by the
IdP and verified against its JWKS; no session auth is needed
because the SET is the auth. A verified event revokes through the
broker (session-revoked with a session id revokes that session;
other events revoke the user); an unknown subject is accepted
(202) but not applied. A provider with no profile configured
refuses all signals (401). See [Revocation](revocation.md) for the
per-IdP setup.

## CLI

`cmd/aip` — `aip login|health|exchange|mint|revoke|list|get-session`.
It speaks the same REST API (no new surface). `aip login --email`
stores the session cookie in `~/.aip/session.json` (0600);
`AIP_SERVER_URL`, `AIP_GATEWAY_KEY`, `AIP_SESSION_FILE` configure
it. Build: `go build -o /tmp/aip ./cmd/aip` (built in CI).
