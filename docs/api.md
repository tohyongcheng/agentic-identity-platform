# API completeness (v1.2)

Full spec: `openapi.yaml` (OpenAPI 3.1, 63 paths). CI validates that
it parses and that it has at least 40 paths — the spec is
hand-maintained, so the check catches drift into invalid YAML
(two pre-existing YAML errors were fixed in v1.0). v1.2 adds
`POST /v1/signals/idp/{provider}` (IdP CAEP receiver).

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
`/v1/policy-tools`.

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
memory (10,000-entry cap, oldest evicted first). A Postgres backend
error is fail-open on replay only: the call proceeds and mints
normally (see `docs/ha.md`).

## New resources (v1.0)

| Endpoint | What it is |
|---|---|
| `GET /v1/sessions`, `GET /v1/sessions/{id}` | Stored session records, tenant-scoped. Cross-tenant reads are 404. |
| `GET /v1/revocations` | Revocation log: audit events with action `revoke` / `secret_revoke_all`, chronological. |
| `GET /v1/permission-sets` | Distinct permission sets from grants, with `grant_count`. Users see only their own grants' sets. |
| `GET /v1/policy-tools` | Distinct tools named in policies (`allowed` / `denied` / `high_impact`) with the naming policy. **Derived view, not the signed tool registry** — the registry with description hashes is v0.5b's `docs/tool-registry.md`; this endpoint only shows what the PDP knows. |

## Per-team policy

`Policy` gains `team_id` and `max_calls_per_day`:

- A policy with `team_id` set applies only to calls from that
  team; a tenant policy (`team_id` empty) applies to every team.
- Evaluation is conjunctive across all applicable policies, so a
  team policy can only **narrow** a tenant policy, never widen it
  (a team policy cannot re-allow a tool the tenant policy denies).
- `max_calls_per_day` caps successful exchanges per day for the
  policy's scope: a team policy's cap counts that team's calls, a
  tenant policy's cap counts the whole tenant's calls. Denied and
  stepped-up calls never consume quota. A resumed (approved)
  step-up call is still quota-checked — an approval is not a quota
  exemption.
- Quota counters are shared in Postgres in server mode
  (`quota_counts`, atomic reserve — see `docs/ha.md`) and reset at
  UTC midnight; in local mode they are in-process and a restart
  resets the day's counts (fail-open on quota only — every other
  decision still fails closed). With Postgres the reserve is a
  short transaction under a per-tenant advisory lock, so the
  ceiling is exact across replicas (v1.2).

## IdP CAEP receiver (v1.2)

`POST /v1/signals/idp/{provider}` — accepts a signed Security
Event Token pushed by an identity provider acting as an SSF
transmitter (Entra, Okta, Google). The SET is RS256-signed by the
IdP and verified against its JWKS; no session auth is needed
because the SET is the auth. A verified event revokes through the
broker (session-revoked with a session id revokes that session;
other events revoke the user); an unknown subject is accepted
(202) but not applied. A provider with no profile configured
refuses all signals (401). See `docs/revocation.md` for the
per-IdP setup.

## CLI

`cmd/aip` — `aip login|health|exchange|mint|revoke|list|get-session`.
It speaks the same REST API (no new surface). `aip login --email`
stores the session cookie in `~/.aip/session.json` (0600);
`AIP_SERVER_URL`, `AIP_GATEWAY_KEY`, `AIP_SESSION_FILE` configure
it. Build: `go build -o /tmp/aip ./cmd/aip` (built in CI).
