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

## v0.4 — in progress

- OpenTelemetry observability (this branch): OTEL SDK, OTLP/HTTP
  + stdout exporters, traces across HTTP/broker/gateway/vault/
  SCIM/OAuth/audit-sync/adapters, metrics, trace-correlated
  structured logs, `/healthz` OTEL status, graceful shutdown so
  the batcher flushes. See `docs/observability.md`.

## v0.4e — done (this branch)

- Sub-agent chain verification (spec §6, audit gap 6): the broker
  verifies `act_chain` itself — every hop must hold a live grant
  for the same user/tenant, be registered and unsuspended, no
  cycles, leaf is the root grant's agent, length within the
  tenant's `max_delegation_depth` (default 3, clamped [1, 10],
  settable via `POST /v1/tenants` / `PUT /v1/tenants/{id}`).
  The token is minted with the **intersection** of every hop's
  live grant permissions, reported as `effective_permissions`, and
  the full verified chain is in every audit record. An empty
  scope list on a hop imposes no narrowing (identity element of
  the intersection). See `docs/chain.md`.
- Per-team DEKs (spec §8A, audit gap 8): refresh tokens are sealed
  under a per-team DEK wrapped by the master key; ciphertext
  format `aipv2:` + base64(version || nonce || ct); legacy
  bare-base64 ciphertexts are rejected. Team isolation is
  cryptographic — cross-team decryption fails (tested).
- Master-key / DEK rotation without restart (audit gap 8):
  `POST /v1/keys/rotate` (team-dek / master; master rotation
  re-wraps every DEK and rolls back on failure),
  `POST /v1/keys/shred` (team / tenant crypto-shredding).
  Old DEK versions stay decryptable until their leases expire.
  See `docs/secrets.md`.
- Version 0.4.3. Reconciliation note: v0.4b → 0.4.1, v0.4d →
  0.4.2, v0.4c stayed 0.4.0 — merge the v0.4 branches in order
  and take the highest version (see `docs/chain.md`).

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
