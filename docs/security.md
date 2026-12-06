# Security

Read this before deploying beyond a laptop. It states the threat
model, what is and is not a security boundary, and how to report a
vulnerability.

## Threat model

The platform assumes three trust zones:

| Zone | Trust | Holds |
|---|---|---|
| **Sandbox / agent** | Untrusted | Placeholder only. Never a real secret, never a refresh token, never a long-lived credential. |
| **Gateway (PEP)** | Trusted enforcement point | The one-call token, injected on egress only, for an allowed destination only. |
| **Broker / vault / control plane** | Trusted | Refresh tokens, master key, DEKs. The broker is the only component that ever reads the vault. |

An agent is assumed to be potentially rogue: it may try to exfiltrate
credentials, call tools it was not granted, widen its permissions
through a sub-agent, or replay a stolen token. The defences, in order
a call passes through them:

1. **Attestation** — the workload proves what it is (SPIFFE/SVID)
   before the broker talks to it.
2. **Tool registry hash** — the description + schema the agent acted
   on must match the registered SHA-256 hash, or the call is refused
   before policy is even consulted.
3. **PDP** — per-call allow / deny / step-up, conjunctive across all
   applicable policies, fail closed.
4. **Rate limits + DPoP** — token-bucket ceilings per agent / grant /
   destination; DPoP proof binds the token to method + URL + token
   hash, so a stolen bearer token does not replay.
5. **Broker minting** — 5-minute, audience-bound tokens; the
   effective permission is the intersection of user authority and
   agent capability; sub-agent chains narrow only.
6. **Gateway injection + redaction** — the token is injected on
   egress and scrubbed from the response.
7. **Audit + revocation** — every decision is hash-chained and
   auditable; revocation cascades (grant / session / agent / user)
   and propagates via signed SSF/CAEP signals, with provider-side
   token revocation on revoke.

## What is NOT a security boundary

Honest limits — do not build on these as if they were guarantees:

- **The local adapter is not a security boundary.** Its capability
  profile says so. Local mode is for the developer's own agents on
  a trusted laptop. Do not run untrusted agents in local mode
  expecting sandbox isolation — use a team server / BYOC sandbox.
- **A laptop is a trusted device, not a sandbox host.** Anyone who
  can log in to the laptop can, in principle, reach the local
  daemon. The daemon binds localhost only and must never be
  exposed on a LAN or the internet.
- **The hash-chained audit log detects tampering; it does not
  prevent it.** A host with write access can delete the whole log.
  Export to a SIEM / object-lock store for real tamper-evidence.
  The chain is not yet key-signed (HMAC/Ed25519 with a KMS key is
  a follow-up).
- **Dev login is not authentication.** `AIP_DEV_LOGIN=true` lets
  anyone log in as any seeded user with no password. Demo and
  evaluation only.
- **The demo provider is not a real credential.** `demo_at_…`
  tokens are clearly labelled and worthless outside the demo.
- **Bearer tokens within their TTL.** A token stolen inside its
  5-minute window is usable until expiry unless DPoP proof
  enforcement (`AIP_PROOF_ENFORCE=true`) is on. Keep TTLs short
  and enable proof enforcement where the gateway supports it.

## Demo-mode warnings

- Set `AIP_DEV_LOGIN=false` on any shared deployment and use OIDC.
- Set `AIP_MASTER_KEY` (64 hex chars) and `AIP_SESSION_SECRET`
  from a secret manager / KMS in production. Never commit them.
  Without `AIP_MASTER_KEY` the server starts with an ephemeral dev
  key and logs a warning — data sealed under it is lost on restart.
- Run behind TLS; the server itself serves plain HTTP unless
  in-process TLS is configured (`AIP_TLS_CERT` / `AIP_TLS_KEY`,
  min TLS 1.2, half-config fails at startup).
- The seeded demo tenant, demo agent, demo grant and demo policy
  are for local evaluation only. A production deployment should
  seed its own tenant, or disable the demo seed.
- `AIP_CARD_SIGNING_KEY` and `AIP_DPOP_KEY` are ephemeral per
  process when unset — cards and DPoP keys do not survive a
  restart. Set them from a secret manager in production.
- SBOM: CI generates `sbom.spdx.json` (SPDX) on every push.
  Release SBOMs are published with signed tags (see GOVERNANCE.md).

## Key handling

- Refresh tokens are envelope-encrypted (AES-256-GCM, per-tenant
  DEK, local KMS key). Per-team DEKs are wrapped under the master
  key; with Postgres (v1.4) wrapped DEKs are persisted so any
  replica can decrypt — raw DEKs and the master key never reach
  the store.
- Master rotation re-wraps every DEK with no restart; shredding
  (`POST /v1/keys/shred`) makes every ciphertext under that scope
  permanently undecryptable.
- Key material is never returned by any API and never logged.
  Audit records carry hashed references only.
- In local mode the master key is created on first run and stored
  via the OS keychain where available (`GET /v1/local/status`
  reports the actual backend). No hardware backing is claimed
  where it does not exist — see [Laptop](laptop.md).

## Secrets and audit in spans/logs

OTEL span attributes carry IDs and names only. The redaction rule
drops any attribute key containing `token`, `secret`, `password`,
`authorization`, `api_key`, `code`, or `client_secret`. Tests assert
a broker span never contains an access token. Structured logs are
correlated with `trace_id` / `span_id` and follow the same rule.

## Reporting vulnerabilities

See [`SECURITY.md`](../SECURITY.md) for how to report a
vulnerability. Do not file a public issue for a security bug —
report it privately through the channel named there.

## What is still open

- No live SPIRE agent test yet (client tested against stubs only);
  JWT-SVIDs are not wired; remote TCP to a SPIRE server is
  insecure/dev-only.
- No live multi-replica Kubernetes test yet (no cluster in the
  dev VM); cross-replica data paths are live-tested with two
  brokers/processes against one Postgres.
- No cloud-adapter API keys have been exercised live (E2B /
  Daytona / Modal / Vercel / Cloudflare / Northflank /
  Microsandbox are honest not-configured without credentials).
- SSF/CAEP: no IdP CAEP receiver profiles beyond Entra / Okta /
  Google; Google sends RISC account events, not full CAEP.
- Full Cedar engine is not on main (it exists on the unmerged
  `v1.5-k8s-cedar` branch); main's `AIP_PDP=cedar` is the
  Cedar-compatible subset, not the full engine.
- See [Enterprise readiness](enterprise-readiness.md) and
  [Roadmap](roadmap.md) for the full list.
