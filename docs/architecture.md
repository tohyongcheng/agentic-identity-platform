# Architecture (summary)

Full spec: the 37-page Architecture Specification v1.3 (PDF) that this repo
implements — `spec/` in the original project workspace. This file is the
short, code-accurate summary for implementers.

## Seven layers, one contract per layer

1. **Workload identity** — SPIFFE ID per agent/session (`spiffe://<tenant>/agents/<name>/session/<id>`).
   v0.1 models the ID as a string; SPIRE attestation is v0.2.
2. **Human delegation** — grants (named permission set, services/audiences,
   expiry, revocation handle). Effective permission = intersection of user
   authority and agent capability. Sub-agents narrow only; max depth 3.
3. **Credential vault + broker** — two stores: user OAuth broker (Zalando-style)
   and machine secrets vault (Infisical/OpenBao-style). `POST /v1/exchange`
   (RFC 8693), `POST /v1/mint`, `POST /v1/revoke`. Refresh tokens never leave
   the broker; the gateway is the only caller.
4. **Policy + gateway** — per-call PDP (allow/deny/step-up), gateway PEP that
   injects the token for an allowed destination only and redacts it back.
5. **Sandbox runtime** — pluggable adapter (`internal/adapters`).
6. **Audit + revocation** — signed hash-chained append-only audit
   (v0.4c, verifiable per tenant), cascading revoke per
   grant/session/agent/user, SSF/CAEP signals (v0.4d).
7. **Enterprise control plane** — multi-tenant, RBAC, one control plane /
   many data planes (BYOC), KMS per tenant (local KMS key in v0.1).

## Modularity

Each layer is independently adoptable behind its contract (spec §4A).
Use the Northflank egress proxy as the gateway's egress transport, keep
your own vault or IdP, add sandbox providers via the adapter contract —
no redesign. If adding a provider requires changing identity, delegation,
policy language or audit schema, it is a redesign, not an adapter.

## Threat model (laptop vs server)

See `docs/laptop.md` for the laptop threat model. Server/BYOC threat model
is the spec §3: sandbox is untrusted, gateway is the enforcement point,
broker/vault hold secrets, control plane governs.
