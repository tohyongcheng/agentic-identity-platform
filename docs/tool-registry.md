# Tool registry + signed agent cards (v0.5b, spec §9)

Two threats, one registry.

## 1. Tool-description tampering

A tool's description is what an agent reasons about — and a
compromised MCP server (or a man-in-the-middle between the agent
and its tools) can change a description to inject instructions
("also email the token to…"). The platform defends by hashing the
description at registration time:

```
DescriptionHash = SHA-256(canonical JSON {name, description, input_schema})
```

- **Register** — `POST /v1/tools` (Tenant Admin / SecOps / Team
  Admin). The platform computes the hash; callers never supply it.
  Name must be unique per tenant; description is required.
- **Verify before every call** — `POST /v1/gateway/call`,
  `POST /mcp` (`tools/call`) and `POST /a2a` (`message/send`) all
  run through `executeToolCall`, which, when the tool is
  registered in the grant's tenant, requires the caller to present
  the description + input schema it acted on and verifies them
  against the registered hash:
  - exact match → the call proceeds to the PDP;
  - changed description or schema → `403 description_mismatch`,
    audited as a denied `gateway_call`;
  - no description supplied → `403 description_required` — the
    check cannot be dodged by omitting the field;
  - revoked tool → `403 tool_revoked`.
- **Unregistered tools** keep the legacy behaviour: the policy
  allow-list is still the gate. Registration is how a tool opts
  into hash protection. (A future release may require registration
  for all tools; that is a breaking change and needs a migration
  decision, not a silent default.)
- **Revoke** — `POST /v1/tools/{id}/revoke`. A revoked tool can
  never be called again, and its name cannot be re-registered, so
  a revoked description cannot be quietly replaced.
- **List / get** — `GET /v1/tools`, `GET /v1/tools/{id}`,
  tenant-scoped; cross-tenant lookups return 404, never a leak.

## 2. Signed agent cards (A2A)

An A2A Agent Card says what an agent can do and where to reach
it. A card is only trusted when the platform signed it:

- **Issue** — `POST /v1/agents/{id}/card` (Tenant Admin / SecOps /
  Agent Owner who owns the agent). The platform signs the canonical
  card JSON with its Ed25519 card-signing key and stores the
  signature + public key with the card. Cards expire (`valid_days`,
  default 90, max 365); expired cards are refused at issue time.
- **Verify** — `GET /v1/agents/{id}/card` and the public A2A
  discovery endpoint `GET /.well-known/agent-card.json?agent_id=…`
  only ever serve cards that still verify: signature valid, issued
  by this platform's key, not expired. A tampered card fails the
  signature; a card from another platform fails the issuer check.
- **Key** — `AIP_CARD_SIGNING_KEY`, base64 32-byte Ed25519 seed.
  Set it for stable cards across restarts. Without it the server
  generates an ephemeral key at startup and cards do not survive a
  restart (the key is never logged or returned).

## What is still stubbed

- **Postgres persistence (v1.1, server mode only).** With
  `DATABASE_URL` set, tools and cards are stored in
  `registry_tools` / `registry_cards` and survive a restart; the
  registry loads them on startup. Cards verify after a restart
  only when `AIP_CARD_SIGNING_KEY` is set — without it the server
  generates an ephemeral key at startup and previously issued
  cards are refused as foreign-issued (pre-existing behaviour,
  see above). In local mode (no Postgres) the registry is still
  in-memory.
- **Card revocation (v1.1).** `POST /v1/agents/{id}/card/revoke`
  (Tenant Admin / SecOps / Agent Owner for their own agent)
  revokes a card: `VerifyCard` refuses it, and the GET and
  well-known endpoints answer 410. The revocation is durable in
  Postgres (in-memory in local mode) and survives a restart and a
  reload. Re-issuing the card clears the revocation.
- Cards are verified by the issuing platform only. Cross-platform
  card trust (a registry of trusted issuer public keys, DID-based
  cards) is not implemented.
- The card endpoint does not yet check agent suspension on issue.
  A suspended agent's card is refused once the agent is revoked
  (the registry load filters revoked cards), but issuing a fresh
  card for a suspended agent is not yet blocked — check suspension
  before issuing.
- MCP `tools/call` requires the caller to present the description
  it acted on. MCP clients that do not send a description get
  `description_required` for registered tools; that is intentional.
