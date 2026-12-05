# MCP + A2A gateway (v0.5b, spec §9)

The platform speaks two agent protocols, both as thin transports
over the same enforcement path — never as second execution paths.

## MCP — `POST /mcp` (JSON-RPC 2.0)

- `initialize` → protocol version `2025-06-18`, `tools`
  capability, server info (name + platform version).
- `ping` → `{}`.
- `tools/list` → the caller's tenant's registered, non-revoked
  tools: name, description, inputSchema, description_hash.
- `tools/call` → executes the tool. Params must include `name`,
  `description`, `inputSchema`, `arguments`, plus the execution
  context (`grant_id`, `agent_id`, `session_id`, `audience`,
  `url`, optional `method`, `approval_id`, `placeholder`).
  Description + inputSchema are **required**: they are what the
  caller acted on, and the registry verifies them against the
  registered hash before the call runs (see
  `docs/tool-registry.md`). A high-impact tool that steps up
  returns a result with `step_up_required` + `approval_id` instead
  of executing — the caller gets it approved, then retries with
  `approval_id`, exactly like the REST gateway.
- Unknown methods return JSON-RPC `-32601`; bad params `-32602`;
  denials are `-32000` with the platform error code in the message
  (e.g. `description_mismatch: …`, `policy_denied: …`).

## A2A — `POST /a2a` (JSON-RPC 2.0, `message/send` only)

- `message/send` → the message text is carried for the audit
  record; the tool call itself is explicit (`tool` +
  `description` + `inputSchema` + `arguments` + execution
  context), exactly like MCP `tools/call`, so a call cannot be
  smuggled past the registry inside free text. A successful call
  returns a completed task with the (redacted) upstream body as a
  text artifact. Other methods return `-32601`.
- Agent discovery: `GET /.well-known/agent-card.json?agent_id=…`
  serves the signed card (see `docs/tool-registry.md`).

## One execution path

```
REST /v1/gateway/call ─┐
MCP tools/call ─────────┼─→ executeToolCall ─→ registry hash check
A2A message/send ───────┘                    ─→ PDP (fail closed / step-up)
                                             ─→ broker exchange (5-min, audience-bound)
                                             ─→ destination-bound gateway call
                                             ─→ audit (allow + deny)
```

A protocol choice can never bypass a check: a call the policy
would deny is denied on every protocol, a tampered description is
refused on every protocol, and the credential is still injected
only for the granted audience and redacted from the response on
every protocol. The tests prove it: the same tampered-description
and high-impact cases are exercised through MCP and A2A, not just
REST.

## Auth

Both endpoints accept a logged-in session (the tenant comes from
the user) or the gateway shared key (`X-AIP-Gateway-Key`). A
gateway-key call without a session must supply `tenant_id` in the
`tools/list` params; tool calls resolve the tenant from the grant.
Unauthenticated requests get 401.

## What is still stubbed

- MCP: no `resources/*`, `prompts/*`, sampling, or server-side
  tool serving — the platform is a gateway for its registered
  tools, not a general MCP server. Notifications are ignored.
- A2A: no task lifecycle beyond a single synchronous
  `message/send` → completed task (no streaming, no task
  polling/cancel, no push notifications, no multi-turn
  conversations). Those are protocol extensions, not security
  gaps: every call still goes through the same enforcement path.
- No rate limiting on this base (the v0.4b branch adds
  per-agent/per-grant/per-destination limits to the broker);
  MCP/A2A calls are otherwise subject to the same session call
  budget the policy enforces.
