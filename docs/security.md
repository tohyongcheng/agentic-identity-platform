# Security notes for operators

- Set `AIP_MASTER_KEY` (64 hex chars) and `AIP_SESSION_SECRET` from a
  secret manager / KMS in production. Never commit them.
- Disable dev login in shared deployments: `AIP_DEV_LOGIN=false`.
- Run behind TLS; the server itself serves plain HTTP in v0.1.
- SBOM: CI generates `sbom.spdx.json` (SPDX) on every push.
  Release SBOMs are published with signed tags (see GOVERNANCE.md).
- The demo provider and seeded demo data are for local evaluation only.
