# Policy Decision Point (PDP) options — v0.2

The built-in rule engine stays the default. The PDP is the seam
for swapping it, selected by `AIP_PDP` (`builtin` | `opa` |
`cedar` | `cedar-full`). A misconfigured PDP is fatal at startup — the server
fails closed rather than silently falling back to a different
engine.

## builtin (default)

`internal/policy` — per-call allow/deny/step-up from the stored
`store.Policy` records: allowed tools/hosts, denied tools,
high-impact tools (step-up), session call budget, tenant/agent
scoping, fail-closed with no applicable policy. AuthZEN-shaped
decisions (`allow` / `deny` / `step_up` + reason).

## opa — Open Policy Agent (free, Apache 2.0)

`AIP_PDP=opa`, `AIP_OPA_URL=http://localhost:8181/v1/data/aip/decision`.

The PDP POSTs `{"input": {agent, session, tenant, grant, tool,
destination, call_count, policies}}` to the OPA data endpoint and
reads the decision back. It accepts either an object
`{"decision": "allow"|"deny"|"step_up", "reason": "..."}` or a bare
boolean (`true` = allow). **Fail closed**: transport error,
non-200, or unparseable response all deny.

Example Rego (your policy, in OPA — not in this repo):

```rego
package aip
default decision := {"decision": "deny", "reason": "default deny"}
decision := {"decision": "allow", "reason": "allowed"} if {
  input.tool == "http.fetch"
}
```

Run OPA as a separate service (`openpolicyagent/opa` image or
binary); this repo does not bundle it. Test it with the fake OPA
server in `internal/policy/pdp_test.go`.

## cedar — Cedar-compatible subset

`AIP_PDP=cedar`, `AIP_CEDAR_POLICIES=/path/to/policies.json`.

Evaluates a small, documented subset of Cedar JSON policies:
permit/forbid effects, principal/action/resource matching with
`*` wildcards, forbid-wins-over-permit, default deny, and a
`max_calls` condition. **It is NOT the full Cedar engine** — no
Cedar language parser, entity store, or schema validation. A
policy file using anything outside the subset is rejected at load
time with an explicit error, never silently ignored.

```json
[
  {"effect": "permit", "principal": "agt", "action": "http.fetch",
   "resource": "api.github.com", "conditions": {"max_calls": 100}},
  {"effect": "forbid", "principal": "*", "action": "email.send", "resource": "*"}
]
```

For full Cedar, use the Cedar libraries (Rust/Go) as a PDP
implementation behind the same `policy.PDP` interface — that is
what `cedar-full` (v1.5, below) does.

## cedar-full — full Cedar engine (v1.5)

`AIP_PDP=cedar-full`, `AIP_CEDAR_POLICIES=/path/to/policies.cedar`
(a Cedar language document, not JSON).

Built on the free open-source `cedar-policy/cedar-go` library
(Apache-2.0, v1.8.0 — the newest version compatible with the
repo's Go 1.24 toolchain; v1.9.x needs Go 1.26). The real Cedar
authorizer decides: `permit`/`forbid`, `when`/`unless`
conditions, entity attributes, and context. See
`examples/cedar/policies.cedar` for a working document.

Request mapping:

| Cedar | Value |
|---|---|
| principal | `Agent::"<agentID>"`, attributes `tenant`, `team`, `session` |
| action | `Action::"<tool>"`, attribute `name` |
| resource | `Resource::"<destination>"` (or `Resource::"none"`), attribute `host` |
| context | `{callCount, callsToday, tenantCallsToday, grant}` |

Cedar has no step-up concept, so the platform layers its own
rules on top of the Cedar decision, exactly as the built-in
engine does:
1. Stored-policy applicability (enabled, tenant, team, agent),
   daily quotas, and stored denied-tools are checked first —
   Cedar never widens a stored policy.
2. A Cedar Deny (or an authorizer error) is a Deny, fail closed.
3. A Cedar Allow for a tool the stored policies list as
   high-impact becomes `step_up` (human approval) instead of
   Allow — so a policy must *permit* `email.send` for the
   step-up layer to see it; permitting it does not let it
   execute without approval.

`TestCedarFullParity` proves the point: a Cedar policy set that
mirrors a stored policy gives identical allow/deny/step-up
decisions to the built-in engine on the core cases (allowed
fetch, bad host, high-impact step-up, session budget, unlisted
tool, no applicable policy). `TestCedarFullAttributeCondition`
proves Cedar conditions can narrow *beyond* the built-in
engine (a permit gated on `principal.tenant == "tnt"` denies
a tenant the stored policy would allow).

## Choosing

- Start with `builtin` — it is tested, self-contained, and
  sufficient for a single team.
- Move to `opa` when policy becomes code you want in CI, versioned
  and reviewed separately from the platform.
- Use `cedar` when you want Cedar-shaped policies without running
  an OPA server, and stay inside the documented subset.
- Use `cedar-full` when you want the real Cedar language —
  conditions on attributes and context, `forbid` policies that
  compose with permits — without running an OPA server. It is
  the same `policy.PDP` interface, so enforcement points do not
  change.
