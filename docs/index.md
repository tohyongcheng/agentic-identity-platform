# Documentation index

> The developer docs also ship as a real docs site — [Cloudflare Nimbus](https://nimbus-docs.com/) + [Diátaxis](https://diataxis.fr/) — in [`docs-site/`](../docs-site/): `cd docs-site && npm install && npm run dev`. Every page ships as Markdown, indexed in `/llms.txt`.

Start at [Quickstart](quickstart.md). Everything else is grouped by
what you are trying to do.

## Start here

| Doc | What it is |
|---|---|
| [Quickstart](quickstart.md) | 10-minute path: run it, log in, exchange, gateway call, revoke, verify audit. |
| [Architecture](architecture.md) | The seven layers, one contract per layer, and the modularity rule. |
| [Security](security.md) | Threat model, what is and isn't a security boundary, demo-mode warnings. |
| [Enterprise readiness](enterprise-readiness.md) | Pre-production checklist: what is tested, what was fixed, what is still stubbed. |

## Run it

| Doc | What it is |
|---|---|
| [Configuration](configuration.md) | Complete env-var reference, checked against `cmd/server/main.go`. |
| [Deployment](deployment.md) | Laptop, Docker Compose, server/BYOC, Helm. |
| [Deploying with Docker Compose](deployment-compose.md) | Self-serve Compose guide: published image, Postgres + ClickStack, optional Redis, production checklist. |
| [Deploying on Railway](deployment-railway.md) | Public demo on Railway's free plan (demo only). |
| [Deploying the docs site on Railway](deployment-docs-railway.md) | Docs site as a second service in the same Railway project (`agentic-identity-docs`). |
| [Deploying on Northflank](omnigent-slice.md) | Broker + gateway + token-socket on Northflank BYOC for the Omnigent slice (see `deploy/northflank/`). |
| [Laptop / local mode](laptop.md) | Single binary on a developer laptop; threat model and key storage. |
| [Postgres](postgres.md) | Postgres store, migrations, live conformance. |
| [TLS](tls.md) | In-process TLS. |
| [HA](ha.md) | Multi-replica behaviour, advisory locks, shared stores. |
| [Observability](observability.md) | OTEL traces, metrics, structured logs, redaction. |
| [Release](release.md) | Signed tags, SBOM, SLSA provenance, cosign, GitHub Releases. |
| [Roadmap](roadmap.md) | What is done, what is next, what is deliberately out of scope. |

## Connect

| Doc | What it is |
|---|---|
| [First agent](tutorials/first-agent.md) | Tutorial: agent + grant + policy, end to end with curl. |
| [First OAuth grant](tutorials/first-oauth-grant.md) | Tutorial: connect a real GitHub/Google/Slack account. |
| [OAuth providers](oauth-providers.md) | Real provider connect flow, audience routing, loud failures. |
| [IdP integration](idp.md) | OIDC login (Entra/Okta/Google) and SCIM 2.0 provisioning. |
| [Secrets](secrets.md) | `SecretProvider` interface and free/open-source backends (Infisical, OpenBao, cloud, local). |
| [Sandbox adapters](adapters/docker.md) | Adapter contract and the live Docker adapter. |
| [Northflank adapter](adapters/northflank.md) | Northflank BYOC egress proxy as `RouteEgress`. |
| [Omnigent integration](omnigent-integration.md) | Design: AIP as the credential source behind Omnigent's `credential_proxy` (Northflank BYOC, GitHub first). |
| [Omnigent minimal slice](omnigent-slice.md) | Built slice: token-socket, Northflank deploy, GitHub end-to-end, what is still untested. |
| [E2B / Daytona](adapters/e2b-daytona.md) | E2B and Daytona adapters (not live-tested). |
| [Modal / Vercel / Cloudflare / Microsandbox](adapters/modal-vercel-cloudflare-microsandbox.md) | Those four adapters (not live-tested). |

## Operate

| Doc | What it is |
|---|---|
| [API reference](api.md) | All 65 endpoints, auth, errors, idempotency, pagination. |
| [Approvals](approvals.md) | Step-up workflow: 202 → approve/deny → resume once. |
| [Rate limiting](rate-limiting.md) | Token-bucket ceilings, shared limiter (Postgres/Redis). |
| [Proof tokens (DPoP)](proof-tokens.md) | DPoP / WIMSE proof tokens, exception tokens. |
| [Attestation](attestation.md) | SPIFFE/SPIRE attestation, per-hop and cross-host. |
| [Audit](audit.md) | Hash-chained audit, verify, prune, SIEM export. |
| [Audit sync](audit-sync.md) | Local-mode audit sync to a team server. |
| [Revocation](revocation.md) | Cascading revoke, SSF/CAEP signals, IdP CAEP receivers, provider-side revocation. |
| [Sub-agent chains](chain.md) | Chain verification, permission intersection, depth limits. |
| [Tool registry](tool-registry.md) | Description hashes, signed agent cards. |
| [MCP / A2A gateway](mcp-a2a.md) | MCP and A2A through the same PDP → broker → gateway path. |
| [PDP](pdp.md) | Policy engines: built-in, OPA, Cedar subset. |
| [Conformance](conformance.md) | Adapter conformance + portability suite. |
| [Verification](verification.md) | The pstack-style verification harness (`scripts/verify.sh`). |

## Reference

| Doc | What it is |
|---|---|
| [OpenAPI spec](../openapi.yaml) | OpenAPI 3.1, 65 paths — the machine-readable API contract. |
| [Architecture spec (PDF)](../spec/) | The full architecture specification (v1.3, 37 pages) this repo implements. |
| [CHANGELOG](../CHANGELOG.md) | Version history. |
| [MAINTAINERS](../MAINTAINERS) | Who maintains it. |

## Contribute

| Doc | What it is |
|---|---|
| [CONTRIBUTING](../CONTRIBUTING.md) | How to contribute; DCO sign-off required on every commit. |
| [SECURITY](../SECURITY.md) | How to report vulnerabilities. |
| [CODE_OF_CONDUCT](../CODE_OF_CONDUCT.md) | Community rules. |
| [GOVERNANCE](../GOVERNANCE.md) | Maintainer model, RFC/ADR process. |
