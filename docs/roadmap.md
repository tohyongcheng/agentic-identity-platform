# Roadmap

## v0.1 (this release) — done

API + broker + policy + gateway, multi-tenancy/RBAC, OIDC, UI (platform +
user views), local + Northflank adapters, laptop mode, tests, CI, SBOM.

## v0.2

- Postgres store (replace JSON file store behind the store interface).
- SPIRE / SPIFFE SVID attestation (real, not modelled).
- Real OAuth providers (GitHub/Google/Slack) behind the Provider interface.
- SCIM 2.0 provisioning.
- Audit sync from local mode to the team server.
- E2B / Daytona / Modal adapters; OPA/Cedar PDP option.
- Live Northflank API calls in the Northflank adapter.

## v1.0

- SSF/CAEP real-time revocation, signed audit (hash-chained/WORM).
- Secure Enclave / TPM-backed local keys.
- Conformance suite for adapters; signed releases; LTS.
