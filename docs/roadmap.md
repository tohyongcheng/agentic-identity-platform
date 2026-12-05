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

## v0.3

- Real OAuth providers (GitHub/Google/Slack) behind the Provider interface.
- SCIM 2.0 provisioning.
- Audit sync from local mode to the team server.
- Modal / Vercel / Cloudflare / Microsandbox adapters.
- Live Northflank / E2B / Daytona API calls in the adapters.
- Real SPIRE gRPC Workload API client; full Cedar engine option.

## v1.0

- SSF/CAEP real-time revocation, signed audit (hash-chained/WORM).
- Secure Enclave / TPM-backed local keys.
- Conformance suite for adapters; signed releases; LTS.
