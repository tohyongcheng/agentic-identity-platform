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

## v1.0 — done 2026-12-05

- HA fail-closed: Postgres advisory lock per tenant for audit-chain
  appends (live-tested: two stores, 20 concurrent appends, all
  landed); Helm PDB, liveness/readiness probes, resource limits,
  anti-affinity, rolling update. See `docs/ha.md`. Known gap:
  idempotency store and quota counters are per-replica; a shared
  store/counter is v1.1. No live multi-replica K8s test yet (no
  cluster in the dev VM).
- In-process TLS (`AIP_TLS_CERT` / `AIP_TLS_KEY`, min TLS 1.2,
  half-config is a startup fatal); behind-a-proxy mode remains the
  default. See `docs/tls.md`.
- Per-team policy (`team_id`, `max_calls_per_day`, conjunctive
  narrowing only) and daily quotas. See `docs/api.md`.
- Idempotency keys on exchange/mint; cursor pagination on all list
  endpoints; new resources sessions / revocations /
  permission-sets / tools. `aip` CLI skeleton. See `docs/api.md`.
- Release engineering: `CHANGELOG.md`, `MAINTAINERS`,
  `docs/release.md`; CI validates `openapi.yaml` (41 paths, fixed
  two pre-existing YAML errors) and builds the CLI.
- SSF/CAEP real-time revocation and signed audit (hash-chained)
  landed earlier as v0.4d / v0.4c; Secure Enclave / TPM-backed
  local keys are still open.

## v1.1 (next)

- Shared idempotency store + shared quota counter (Postgres/Redis)
  so multi-replica ceilings are exact, not replicas × cap.
- Live multi-replica Kubernetes test (kill one pod, verify chain).
- SLSA provenance generator + cosign image signing.
- `helm template` / `helm lint` in CI.
- Provider-side token revocation on revoke; full Cedar engine option.
