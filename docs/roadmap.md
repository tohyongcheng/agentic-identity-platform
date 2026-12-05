# Roadmap

## v0.1 (this release) — done

API + broker + policy + gateway, multi-tenancy/RBAC, OIDC, UI (platform +
user views), local + Northflank adapters, laptop mode, tests, CI, SBOM.

## v0.2 — done (this release)

- Postgres store behind the `store.Store` interface (in-memory
  default, Postgres via `DATABASE_URL`); live conformance test
  skips without a real Postgres — run it before production.
- SPIRE / SVID attestation: SPIFFE ID validation, `Attestor`
  interface, dev attestor, SPIRE stub (gRPC Workload API client
  is the next step); broker enforces attestation when configured.
- OPA client + Cedar-compatible subset behind the PDP interface;
  built-in engine stays the default; all fail closed.
- E2B + Daytona adapters (honest: no live API calls claimed).

## v0.3 — done (this release)

- Real OAuth providers (GitHub/Google/Slack) behind the Provider
  interface: connect flow (`/auth/connect`, PKCE S256), refresh
  tokens encrypted into Connections, audience-based routing in
  Exchange, loud failure when a real provider is not configured
  (never a silent demo fallback). See `docs/oauth-providers.md`.
- SCIM 2.0 provisioning (Users/Groups, bearer-token auth, group →
  role mapping, deprovision cascades revocation). See `docs/idp.md`.
- Audit sync from local mode to the team server: watermarked,
  at-least-once, deduped by event ID, 60s background push +
  `/v1/audit/sync-now` + `/v1/audit/sync/status`. See
  `docs/audit-sync.md`.
- Modal / Vercel / Cloudflare / Microsandbox adapters (honest:
  no live API calls claimed). See
  `docs/adapters/modal-vercel-cloudflare-microsandbox.md`.

## v0.4b — done (this branch)

- Rate limiting (spec §10, §22): token-bucket ceilings per agent
  (60/min), grant (30/min) and destination (20/min), resolved
  from policy (most restrictive wins, narrow-only), enforced in
  Exchange (agent + grant), MintLease (agent) and GatewayCall
  (destination). Breach returns 429 + Retry-After and is audited
  (`rate_limit` deny) and metered (`aip.rate_limit.breaches`).
  `GET /v1/rate-limits` reports remaining tokens. See
  `docs/rate-limiting.md`.
- DPoP / WIMSE proof tokens (spec §5, §10): `internal/proof`
  `ProofToken` interface with a DPoP (RFC 9449, Ed25519)
  implementation; broker issues a proof bound to the downstream
  method/URL/access-token hash, the gateway verifies it before
  injecting (a stolen bearer token alone does not replay);
  presented-proof enforcement on Exchange is opt-in
  (`AIP_PROOF_ENFORCE=true`, `AIP_DPOP_KEY` for a stable key).
  Exception tokens for CLIs/SDKs: 5–15 min, narrowed scopes,
  justification, review date, DPoP-bound when a public key is
  supplied, auto-revoked on session end. See
  `docs/proof-tokens.md`.

## v0.4 — in progress

- OpenTelemetry observability (this branch): OTEL SDK, OTLP/HTTP
  + stdout exporters, traces across HTTP/broker/gateway/vault/
  SCIM/OAuth/audit-sync/adapters, metrics, trace-correlated
  structured logs, `/healthz` OTEL status, graceful shutdown so
  the batcher flushes. See `docs/observability.md`.

## v0.4a — done (this branch)

- Step-up approval workflow (spec §7): a PDP `step_up` no longer
  collapses to a deny — the broker creates a pending approval and
  the exchange/gateway call returns 202 with its ID; a human
  approves/denies it (`POST /v1/approvals/{id}/approve|deny`),
  and the original call resumes exactly once with `approval_id`.
  Action classes (delete critical = two distinct approvers,
  send/write = one), 15-minute expiry (lazy, audited), no
  self-approval, no double voting, one denial ends it, arguments
  stored redacted, approval inbox tab in the UI. Approvals are
  `store.Approval` records (in-memory + Postgres). See
  `docs/approvals.md`.


- Live Northflank / E2B / Daytona / Modal / Vercel / Cloudflare /
  Microsandbox API calls in the adapters, with a conformance test
  per provider (including the bypass check: direct IP, DNS, IPv6).
- Real SPIRE gRPC Workload API client; full Cedar engine option.
- Provider-side token revocation on revoke (e.g. GitHub
  `DELETE /applications/{client_id}/token`).
- Postgres live conformance test (currently skips without
  `DATABASE_URL`); Docker Compose tested end to end.
- SCIM bulk + wider filters; per-grant scope narrowing.

## v1.0

- SSF/CAEP real-time revocation, signed audit (hash-chained/WORM).
- Secure Enclave / TPM-backed local keys.
- Conformance suite for adapters; signed releases; LTS.
