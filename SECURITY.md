# Security Policy

## Reporting a vulnerability

Do **not** open a public issue for a vulnerability. Email the maintainers (see `GOVERNANCE.md` for current contacts) with a description, reproduction steps, and impact. We aim to acknowledge within 3 business days and to ship a fix or mitigation within 30 days for high-severity issues.

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | Yes (best effort; pre-1.0) |
| < 0.1 | No |

## What this project does and does not promise (v0.1)

- v0.1 is a first working version, not a hardened production release. The local adapter is explicitly **not** a security boundary. The demo provider mints fake tokens. SPIFFE attestation is modelled, not enforced by SPIRE.
- Secrets handling: refresh tokens are envelope-encrypted at rest and never returned by the API. Report any path that leaks one as a security issue.
- If you deploy v0.1, use it behind TLS, set a real `AIP_MASTER_KEY` and `AIP_SESSION_SECRET`, disable dev login (`AIP_DEV_LOGIN=false`), and configure OIDC.
