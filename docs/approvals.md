# Step-up approvals (v0.4a)

Spec §7: approval is just-in-time and specific, never a blanket
"trust this agent". Until v0.4a a PDP `step_up` decision collapsed
to a denial in `Broker.Exchange` — high-impact actions could never
be approved, so teams would work around it by removing tools from
`HighImpactTools`. v0.4a turns the decision into a workflow.

## Flow

1. **Request.** The agent asks for a high-impact call
   (`POST /v1/exchange` or `POST /v1/gateway/call`). The PDP
   returns `step_up`. The broker creates a pending `Approval` and
   the endpoint answers **202** with
   `{"step_up_required": true, "approval_id": "apr_…", "reason": …}`
   instead of a 403.
2. **Decide.** A human approver opens the approval inbox
   (`GET /v1/approvals`, or the **Approvals** tab in the UI) and
   approves (`POST /v1/approvals/{id}/approve`) or denies
   (`POST /v1/approvals/{id}/deny`, with a reason). The approver
   sees the agent, the user it acts for, the exact action and
   (redacted) arguments, the destination, and the session history.
3. **Resume.** The caller retries the original exchange with
   `"approval_id": "apr_…"` set. The broker validates the
   approval's binding and mints the token. The approval is then
   **consumed** — a second resume with the same ID is refused.

Approvals can also be opened manually with
`POST /v1/approvals` (grant, session, tool, audience, arguments).

## What an approval binds

One approval = one call: agent, grant, session, tool, destination
and the exact arguments. A resume whose agent, grant, session,
tool or audience differs is refused (`approval does not match
this call`). Arguments are stored redacted — any key containing
`token`, `secret`, `password`, `api_key`, `authorization`,
`refresh`, `code` or similar is stored as `[redacted]`, so no
credential material ever appears in the approval record, the UI
or the audit log. See `internal/approvals.RedactArguments`.

## Action classes (spec §7)

| Class | Tools | Approval bar |
|---|---|---|
| `delete` (critical) | delete, destroy, export, grant access, share, revoke, security change, admin, bulk | Step-up + **two distinct approvers** (or deny) |
| `send` | send (email/message/post), spend, merge, publish, post, transfer, pay | Step-up, one approver |
| `write` | write, create, update, modify, edit (to external/shared destinations) | Step-up, one approver |
| `high_impact` | any other tool listed in `HighImpactTools` | Step-up, one approver |

Classification is `policy.ActionClass`; the second-approver rule
is `policy.SecondApproverRequired`. A policy may opt a critical
action down to one approver with `single_approver_critical: true`
on the policy — the default (and the recommended setting) is two.

## Rules

- **Expiry: 15 minutes** (`approvals.DefaultExpiry`). Approval
  requests, approvals and denials are all recorded in the audit
  log with the approver's identity. Expiry is applied lazily on
  every read, decide and resume — no background sweeper is needed
  — and an approved approval that is never resumed still expires.
- **No self-approval.** The approver may not be the user the
  agent acts for, even if that user holds an approver role.
- **No double voting.** One approver counts once, even for
  two-approver actions; the second vote must come from a different
  approver.
- **One denial ends it.** A single denial closes the approval,
  even when a second approver was still needed.
- **Single use.** An approved approval is consumed only after
  the resumed exchange has minted successfully, so a mint failure
  leaves it usable for a retry — but a successful resume can
  never be replayed.
- **Tenant/team isolation.** Approvers see only their tenant's
  approvals; team admins only their team's; a plain user only
  approvals for their own grants. Cross-tenant approve/deny is
  refused, and the inbox never leaks another tenant's requests.

## API

| Endpoint | Who | Notes |
|---|---|---|
| `POST /v1/approvals` | any logged-in user in the tenant | manual create; 201 |
| `GET /v1/approvals?status=pending&grant_id=` | any logged-in user | role-scoped inbox, newest first |
| `GET /v1/approvals/{id}` | any logged-in user who may view it | |
| `POST /v1/approvals/{id}/approve` | tenant_admin / secops / team_admin | 409 if already decided or already voted; 410 if expired; 403 on self-approval |
| `POST /v1/approvals/{id}/deny` | tenant_admin / secops / team_admin | body `{"reason": "…"}`; ends the approval immediately |

`POST /v1/exchange` and `POST /v1/gateway/call` accept
`"approval_id"` and return 202 `step_up_required` when the PDP
steps up. See `openapi.yaml`.

## Storage

Approvals are `store.Approval` records behind the `Store`
interface: in-memory/file DB and Postgres (`approvals` table,
migration in `internal/store/postgres.go`), covered by the shared
conformance contract in `postgres_test.go`.

## Still stubbed (honest)

- No push notification to approvers: the inbox is polled from
  the UI / API. A webhook or email/Slack notify on
  `approval_requested` is a v0.4 follow-up.
- No approval delegation ("approve on my behalf while I'm away")
  and no approval expiry override per policy (only per-request
  `expires_in_minutes` on manual create).
- No batch approvals: one approval binds one call, per spec §7.
  A "narrowly defined batch" is not yet implemented.
