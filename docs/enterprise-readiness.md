# Enterprise readiness checklist

What an enterprise adopter should verify before production, what
is tested, and what is still stubbed. Nothing in this document is
claimed as tested unless the test suite actually runs it here.

## What is tested (run locally, `go test ./... -count=1 -race`)

See the test files for the full list; headline coverage:

- **Exchange / mint / revoke** — happy path, wrong audience,
  expired grant, revoked grant / session / agent / user cascades,
  delegation depth > 3, sub-agent narrowing (different permission
  set denied), chain intersection (child minted with the
  intersection of every hop's live grants, forged / suspended /
  revoked hop denied, per-tenant depth), unique tokens per
  exchange, audit on allow and deny.
- **Policy** — table-driven allow / deny / step-up, session call
  budget, host allow-list including suffix-trick hosts, disabled
  policies, tenant/agent scoping, fail-closed with no policy.
- **Gateway** — token injected only for the granted audience
  (`CallChecked`), suffix-trick denial, redaction of every
  occurrence in the response body, upstream errors.
- **Vault** — round-trip, cross-tenant decrypt failure, **cross-team
  decrypt failure**, per-team DEK rotation without restart, master-key
  rotation re-wrapping every DEK, crypto-shredding a team/tenant,
  tampered / truncated / non-base64 / legacy-format ciphertext
  failure, wrong master key, non-deterministic ciphertext (random
  nonce), key validation.
- **Auth** — RS256 ID-token verification against a real JWKS
  (happy path, expired, wrong issuer, wrong audience, missing
  audience, wrong kid, wrong key, `alg=none`), PKCE S256
  (RFC 7636 test vector), session-cookie tamper / expiry /
  cross-secret rejection, RBAC role matrix for all six roles.
- **Secrets providers** — local (cross-tenant, rotate, lease,
  break-glass, audit completeness), Infisical and OpenBao against
  mock HTTP servers (auth, not-found, dynamic leases, namespaces),
  cloud via workload identity (token file, metadata endpoint,
  tenant-scoped names, honest rotate-not-implemented).
- **API** — unauthenticated 401s, dev-login, gateway-key strict
  mode, RBAC matrix per endpoint, cross-tenant revoke denied,
  tenant isolation for grants / connections / audit, connections
  never leaking refresh material, SCIM API (create/list/get/filter,
  group → role, deprovision cascade, cross-tenant 404, delete
  retains record), audit-sync receive (auth, accept, dedupe on
  retry, status, sync-now 503 without a team server), OAuth
  connect with an unconfigured provider (400), unknown adapter,
  Northflank not-configured, error shape `{error, message}`,
  injection attempts reflected safely.
- **OAuth providers** — GitHub/Google/Slack mint against fake
  token servers (form fields, token value, refresh never in the
  returned token, provider errors surfaced, no-refresh error,
  unconfigured credentials, PKCE S256 challenge, Google offline
  + consent, secret never in the URL).
- **SCIM** — auth required, create/list/get/filter/duplicate/
  bad-email, patch role + name + unsupported path, deprovision
  cascade via PATCH active=false and via DELETE (revoke called,
  record retained), reactivate, groups create/duplicate/list/
  members, group → role table, ServiceProviderConfig honesty.
- **Audit sync** — happy path + idempotent retry (second sync
  sends nothing), offline → retry succeeds without losing events,
  no team server fails, 500 leaves the watermark, watermark
  persists across Syncer instances.
- **Adapters** — Modal/Vercel/Cloudflare/Microsandbox:
  not-configured errors on every method, configured create/
  attest/destroy, Modal+Vercel route-egress empty
  (network/firewall controlled), Cloudflare requires account id,
  Microsandbox returns the configured proxy URL, env wiring,
  registry includes all eight adapters, profiles never leak keys.
- **Broker** — exchange routes to the real provider by audience
  (GitHub), unregistered real provider fails loudly (never a
  silent demo fallback), deprovisioned user denied.
- **E2E (local, no Docker, no external services)** — real server
  in-process: login → team → grant → connection → exchange →
  gateway call to a local test server (token injected upstream,
  redacted in response) → audit → revoke → exchange/gateway
  denied. Negative E2E: wrong audience, expired grant,
  cross-tenant, revoked user, step-up (202 → approve → resume
  exactly once → second resume refused), budget exceeded,
  Northflank not-configured. Laptop E2E: the real `aipd`/server
  binary in `--mode=local` on localhost. Secrets E2E: store →
  broker read → lease → gateway use → rotate → revoke →
  break-glass.

## Bugs the tests found and fixed

| Finding | Fix |
|---|---|
| `VerifyIDToken` called `rsa.VerifyPKCS1v15` with hash `8` (MD5SHA1) instead of `crypto.SHA256` — valid ID tokens failed verification | Use `crypto.SHA256` |
| PKCE: the API sent the raw verifier as the `code_challenge` while advertising `S256` | `auth.CodeChallengeS256` (RFC 7636 test vector in tests) |
| ID-token audience was parsed but never checked | Audience must contain the client ID |
| Gateway injected a token for any URL passed to it | `gateway.CallChecked` binds destination to the granted audience; the API uses it |
| `Exchange` never checked whether the session was revoked | Session-revoked exchanges are denied and audited |
| Agent/user revoke cascades did not audit the grant revocations | Cascades now audit each grant |
| Revoke had no tenant check — a caller could revoke another tenant's objects | Cross-tenant revoke returns 403 |
| Users could list other users' connection metadata in their tenant | Users now see only their own connections |
| Gateway-key mode still accepted a session alone for minting endpoints | With a gateway key configured, only the key is accepted (`gatewayAuthStrict`) |

## What is still stubbed / not tested — do not deploy to production on these

| Item | Status | What to verify before production |
|---|---|---|
| SCIM provisioning | **Implemented in v0.3** (Users/Groups, bearer token, group → role, deprovision cascades revocation; tested incl. live smoke test) | Wire your IdP to `/scim/v2/`; still missing: bulk, wider filters, ETags (v0.4) |
| Postgres store | JSON file store (0600); Postgres in compose is for v0.2 | Swap the store behind its interface; test durability, backup/restore, migrations |
| SPIRE / SPIFFE SVIDs | **Implemented in v0.4d** (real go-spiffe gRPC Workload API client, SVID rotation watcher; tested fail-closed, live smoke test) | Deploy a real SPIRE agent and test against it — no live agent exists in the dev VM, so the client has not yet talked to a real agent |
| SSF/CAEP revocation | **Implemented in v0.4d** (signed SETs, revocation cache, latency measurement; live smoke test: 68µs in-process) | Configure `AIP_SSF_SECRET` + receivers; retry queue and persistent jti replay store are v0.5 |
| Real OAuth providers | **Implemented in v0.3** (GitHub/Google/Slack; connect flow, audience routing, loud failure when unconfigured; tested against fake token servers + live smoke test) | Connect a real provider in staging; test refresh, scope-down, revocation at the provider (provider-side revocation on revoke is v0.4) |
| OPA / Cedar PDP | Built-in rule engine, AuthZEN-shaped decisions | Swap in OPA/Cedar behind the PDP interface; test policy-as-code in CI |
| E2B / Daytona / Modal / Vercel / Cloudflare / Microsandbox adapters | **Implemented in v0.3** (honest not-configured pattern; no live API calls claimed) | Live provisioning + conformance test per provider (v0.4); verify the egress control cannot be bypassed (direct IP, DNS, IPv6) |
| Live Northflank API calls | Adapter records the session + returns the egress proxy URL; API calls are v0.2 | Test against a real Northflank BYOC cluster; verify the proxy cannot be bypassed (direct IP, DNS, IPv6) |
| Audit sync from local mode | **Implemented in v0.3** (watermarked, at-least-once, deduped; tested incl. offline → retry + live smoke test) | **Signed audit (hash chain) implemented in v0.4c** — per-tenant SHA-256 chain, `GET /v1/audit/verify`, retention pruning with anchor, SIEM export (file/webhook), sync-time hash verification; WORM + key-based signing are still v1.0 — see `docs/audit.md` |
| Docker Compose | **Not tested — Docker is not installed in this VM** | Run `docker compose up --build` on a machine with Docker and re-run the E2E suite against it |
| Rate limiting / abuse controls | **Implemented in v0.4b** (per-agent 60/min, per-grant 30/min, per-destination 20/min token buckets; breach = 429 + Retry-After + audit + metric; see `docs/rate-limiting.md`) | Multi-replica ceiling is per-replica (shared limiter is v1.0); SCIM/OIDC/approval endpoints have no rate limit yet |
| Master-key / DEK rotation | **Implemented in v0.4e; shared/persisted DEKs in Postgres in v1.4** (per-team DEK rotation, master-key rotation re-wrapping all DEKs incl. persisted ones, crypto-shredding; two-replica exchange live-tested; tested incl. exchange still working after both rotations, and failing after a shred — see `docs/secrets.md`) | Per-tenant KMS/HSM-backed master key (local KMS key is a deployment default, not an enterprise control) |
| TLS termination | Server serves plain HTTP in v0.1 | Run behind TLS (reverse proxy / ingress) in every non-local deployment |
| Bearer replay within TTL | **Mitigated in v0.4b:** the gateway verifies a DPoP proof bound to method/URL/token-hash before injecting (see `docs/proof-tokens.md`); presented-proof enforcement on Exchange is opt-in (`AIP_PROOF_ENFORCE=true`). A bearer token with no proof still replays within its 300s TTL if the gateway is bypassed — keep the gateway as the only egress path | Enable `AIP_PROOF_ENFORCE=true` once gateway clients present proofs; WIMSE proof tokens are the v1.0 step |

## Known v0.1 boundaries (documented, not hidden)

- **Dev-mode session auth for minting endpoints:** with no
  gateway key configured, a logged-in session can call
  `/v1/exchange` / `/v1/mint` / `/v1/gateway/call`. In production,
  set `AIP_GATEWAY_KEY` — then only the gateway key is accepted
  (tested in `TestGatewayKeyStrictMode`) — and disable dev login
  (`AIP_DEV_LOGIN=false`).
- **Cross-tenant exchange in dev mode:** for the same reason, a
  session-authenticated exchange is not tenant-checked in v0.1.
  With a gateway key configured, only the trusted gateway calls
  exchange, and the gateway is expected to enforce tenancy.
- **The raw `gateway.Call` helper does not bind destination** —
  it is only safe after a policy + destination check. Production
  code must use `gateway.CallChecked` (the API does).
- **The local sandbox adapter is not a security boundary** —
  its profile says so; use it for development only, with narrow
  grants.

## Pre-production checklist for an adopter

- [ ] `AIP_MASTER_KEY` (64 hex) and `AIP_SESSION_SECRET` from a
      secret manager / KMS, never committed; dev login disabled.
- [ ] `AIP_GATEWAY_KEY` set; only the gateway calls minting endpoints.
- [ ] TLS in front of every non-local deployment.
- [ ] OIDC provider configured and tested (not dev login); SCIM
      or manual provisioning with a deprovisioning runbook.
- [ ] Secret provider chosen (`local` / Infisical / OpenBao /
      cloud) and tested with real credentials in staging.
- [ ] `go test ./... -count=1 -race` green on your machine;
      `docker compose up` verified where Docker is available.
- [ ] Audit log shipped to your SIEM; break-glass revoke
      rehearsed; incident runbook for a compromised agent.
- [ ] Sandbox adapter conformance suite run for the runtimes you
      actually use (local adapter alone is not production isolation).
