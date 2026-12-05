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

## v0.5 — done (this branch)

- Docker adapter (`internal/adapters/docker.go`): the first adapter
  with real API calls — Docker Engine API over the unix socket,
  one container per session, `NetworkMode: none` by default,
  placeholder injected via the archive API into `/run/aip/<name>`.
  Live-tested against the real daemon (Ping, create record, Attest,
  Inject + ReadFile round-trip, Destroy); container *start* is
  blocked in this VM (runc `setns` denied — see
  `docs/adapters/docker.md`) and `Create` reports that failure
  honestly. See `docs/adapters/docker.md`.
- Conformance + portability suite (`internal/conformance`):
  no-secret-in-sandbox, secret-scan, destroy-removes,
  cross-tenant-isolation, and a two-adapter portability check.
  Passes on local, on the mem test adapter, and on the Docker
  adapter against a fake Engine API; the live-engine run skips
  honestly where container start is blocked. The suite caught a
  real bug: the local adapter's `Attest` succeeded for destroyed
  sessions (fixed). See `docs/conformance.md`.
- Live Postgres: `TestPostgresLiveConformance` run green against
  real Postgres 16.15 (fresh database required per run — the
  conformance assertions assume no pre-existing rows).
- Docker Compose: tested end to end (see below).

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
  Microsandbox API calls in the adapters (no credentials in this
  VM; the Docker adapter is the live reference — see v0.5 above),
  with a conformance test per provider (including the bypass
  check: direct IP, DNS, IPv6).
- Real SPIRE gRPC Workload API client; full Cedar engine option.
- Provider-side token revocation on revoke (e.g. GitHub
  `DELETE /applications/{client_id}/token`).
- SCIM bulk + wider filters; per-grant scope narrowing.

## v1.0

- SSF/CAEP real-time revocation, signed audit (hash-chained/WORM).
- Secure Enclave / TPM-backed local keys.
- Signed releases; LTS.
