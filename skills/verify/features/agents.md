# Agent registration

## Sub-features

- Register an agent in the caller's tenant (`POST /v1/agents`).
  Fields: `name` (required, unique per tenant), `description`,
  `team_id`, `owner_user_id` (defaults to the caller), `spiffe_id`
  (validated when present), `attest_endpoint` (http(s) URL).
- RBAC: Tenant Admin, SecOps, Team Admin, and Agent Owners (for
  themselves only) may create; plain users and auditors get 403.
- Duplicate name in the same tenant → 409; the same name in a
  different tenant is fine. A supplied team or owner outside the
  caller's tenant → 400. Invalid SPIFFE ID / attest endpoint → 400.
- Creation is audited as `agent_created` (agent id + name, no
  secret material — agents hold none).
- The created agent is usable immediately: it appears in
  `GET /v1/agents` and can be granted, attested, and carded.

## How to get to it (user POV)

A tenant admin registers an agent for a workload they run, then
creates a grant for it and a policy allowing its tools. Before
this endpoint existed, agents could only be seeded by the server
or registered through the store by an operator — a documented gap
in the first-agent tutorial.

## Driving it with scripts/verify.sh

Dev login as `admin@acme.example`, `POST /v1/agents` with a name
and a valid SPIFFE ID. Proves it works: 201, an `id`, the name /
tenant / SPIFFE ID echoed back. Negatives in the same run:
same name again → 409; bad SPIFFE ID → 400; plain user → 403.

## Gotchas

- Name uniqueness is per tenant, not global.
- An Agent Owner naming another user as owner gets 403; an admin
  naming a user in the tenant gets 201 with that owner recorded.
- `team_id` defaults to the caller's team; an explicit team must
  belong to the caller's tenant.
