# SSF / CAEP real-time revocation — v0.4d, v1.2

Revocation in this platform propagates as **signals**, not just as
database rows (spec §11). When a grant is revoked, a session is
killed, an agent is suspended, or a user is deprovisioned, the
broker emits a CAEP event through the SSF hub (`internal/signals`).
Every consumer — this server's revocation cache, the broker itself,
and any configured HTTP receiver (another control plane, the IdP,
a SIEM) — applies it, and the propagation latency is measured.

## Event types (CAEP, OpenID Shared Signals)

| Broker revoke kind | CAEP event type |
|---|---|
| `grant` | `https://schemas.openid.net/secevent/caep/event-type/token-claims-change` |
| `agent` (suspend, cascades to grants) | `.../token-claims-change` |
| `session` | `https://schemas.openid.net/secevent/caep/event-type/session-revoked` |
| `user` (deprovision, cascades to grants) | `https://schemas.openid.net/secevent/caep/event-type/credential-change` |

An event carries: `id` (`sig_<nanos>`), `type`, subject
(`kind` + `id` + `tenant_id`), `reason`, `actor`
(`control-plane`), and `issued_at`. The subject of a cascade is
the agent/user that was revoked; consumers apply the cascade
themselves (suspending an agent revokes its grants, deprovisioning
a user revokes theirs).

## Security Event Tokens (RFC 8417)

Outbound signals are signed SETs: HS256 with the shared secret
`AIP_SSF_SECRET`, `iss=aip`, `aud=aip-signals`, `iat`, `jti` =
event ID, and a single-key `events` map. Signing and verification
are stdlib-only (HMAC-SHA256); no JWT library is involved.

Verification rejects: bad signature, wrong `alg`, missing `jti`,
an event set with != 1 event, a subject with no kind/id, and an
`iat` more than 5 minutes in the future. A receiver with no
`AIP_SSF_SECRET` configured refuses **all** SETs (fail closed).

## Endpoints

- `POST /v1/signals/receive` — accept one signed SET
  (`Content-Type: application/secevent+jwt`, body is the raw SET).
  Returns 202 `{accepted: 1, event_type, subject, latency_ms,
  over_target}`. The event is applied idempotently through the
  broker (`RevokeFromSignal` — same state change as `Revoke`, but
  it does **not** re-transmit, so signals cannot echo between two
  servers) and the revocation cache. 401 on bad signature, missing
  secret, or malformed SET.
- `GET /v1/signals/latency` (Tenant Admin / SecOps / Auditor) —
  measured propagation latency: `{count, last_ns, p50_ns, p95_ns,
  max_ns, over_target_10s, target_ns}`. Target is 10s (spec §11).
  Note: `count` is per-delivery samples (one per consumer per
  event), not per event.
- `GET /v1/signals` (Tenant Admin / SecOps / Auditor) — recent
  events, newest first (last 100).

## Latency — measured, not aspirational

Every delivery records `received_at - issued_at`:

- **In-process**: the hub records one sample per consumer per
  event. Measured in the live smoke test: a grant revoke
  propagated to both local consumers in **68µs** (p50 = max =
  68µs, 0 over target).
- **HTTP receivers**: the transmitter records round-trip latency
  from `issued_at` to a 2xx response; the receiver records
  `received - iat` on receipt.
- **OTEL**: `aip.revocation.latency` (histogram, ms, by event
  type) and `aip.signals.transmitted` (counter, by event type
  and result). See `docs/observability.md`.

## Configuration

| Env | Meaning |
|---|---|
| `AIP_SSF_SECRET` | Shared HMAC secret for signing/verifying SETs. **Required** for any HTTP signalling; without it the hub works in-process only and the receiver refuses all SETs. Generate with `openssl rand -hex 32`. |
| `AIP_SSF_RECEIVERS` | Comma-separated receiver URLs (e.g. `https://peer.example/v1/signals/receive,https://idp.example/ssf`). Each gets a signed SET per event, 5s timeout, no retry in v0.4d. |

## Failure modes

- **Transmission failure never fails the revoke.** The state
  change already happened in the broker; a failed delivery is
  written to the audit log (`signal_transmit`, deny) and the
  revoke still returns success. Check the audit log and
  `/v1/signals/latency` if a receiver stops acknowledging.
- **No retry in v0.4d.** A receiver that is down misses the
  event until the next revoke for that subject. Receivers should
  also poll `/v1/signals` or re-sync state on reconnect; a
  retry queue with backoff is in place since v1.1 (below).
- **Replay**: SETs carry a `jti` (the event ID). Receivers apply
  events idempotently (`RevokeFromSignal` on an already-revoked
  subject is a no-op), and since v1.1 the hub also dedupes by
  `jti` in a persistent replay store — a `jti` seen twice is
  applied once, even across restarts and replicas.

## Retry queue + persistent replay (v1.1)

- **Outbox.** When an HTTP transmitter fails, the event is
  enqueued in the signal outbox (`signal_outbox` in Postgres in
  server mode, in-memory in local mode) and retried by
  `Hub.RetryLoop` every 10s with backoff 1s doubling to 60s.
  After `MaxOutboxAttempts` (10) the entry is dead-lettered and
  counted in `Hub.DeadLettered()`; a dead letter is audited, and
  the revoke itself already succeeded — the signal is a
  notification, never a gate on the revoke.
- **Persistent `jti` replay store** (`signal_replay`, 24h TTL).
  `Hub.Apply` checks it before applying and marks the `jti`
  seen after a successful apply, so a replayed SET is a no-op
  across processes and restarts.
- **Latency.** Every delivery still records `received − issued`
  against the 10s target (`GET /v1/signals/latency`).

## Provider-side revocation (v1.2)

Revoke is no longer local-only. When the broker revokes a grant
(and only for grants whose state actually changed in this call —
not grants revoked long ago), it also revokes that grant's refresh
token at the upstream provider, through
`oauthproviders.Provider.Revoke`:

| Provider | Revocation call |
|---|---|
| GitHub | `DELETE https://api.github.com/applications/{client_id}/token` (Basic auth, `{"access_token": <refresh>}`); 204/200 = revoked, **404 = already revoked (success)** |
| Google | `POST https://oauth2.googleapis.com/revoke` (form `token=<refresh>`) |
| Slack | `POST https://slack.com/api/auth.revoke` (form `token=<refresh>`, requires `{"ok": true}`) |

Rules: best-effort — a provider failure is audited
(`provider_revoke`, deny, with the provider error) and never
fails the local revoke, because the local state change already
happened. A success is audited (`provider_revoke`, allow). A
grant with no connection, no stored refresh token, no revoker
configured, or a demo provider is skipped silently — the local
revoke is what matters. The refresh token is decrypted from the
vault with the same team fallback as exchange (agent's team,
then grant user's team, then tenant-level key) and is **never
logged** — audit details name the provider and the reason only.
The revokers are wired in `cmd/server` from the same OAuth
provider map that mints tokens, so a provider with no client
credentials is never registered and its grants stay local-only.

## IdP CAEP receiver (v1.2)

The other direction: the IdP pushes revocation signals **to**
this server. `POST /v1/signals/idp/{provider}` accepts one
RS256-signed SET (RFC 8417) from Entra, Okta or Google
(`internal/idpcaep`), verified against the IdP's JWKS — never
against a shared secret, and never trusted on the HTTP caller.
A provider with no profile configured refuses everything (401).

| IdP | Issuer | JWKS | Events accepted |
|---|---|---|---|
| Entra | `https://login.microsoftonline.com/{tenant}/v2.0` | `.../discovery/v2.0/keys` | session-revoked, token-claims-change, credential-change |
| Okta | `https://{domain}/oauth2` | `https://{domain}/oauth2/v1/keys` | session-revoked, token-claims-change, credential-change |
| Google | `https://accounts.google.com` | `https://www.googleapis.com/oauth2/v3/certs` | RISC account-disabled, account-purged, account-credential-change-required (plus the CAEP types above) |

Configuration:

| Env | Meaning |
|---|---|
| `AIP_CAEP_ENTRA_TENANT` | Entra tenant id — enables the Entra profile. |
| `AIP_CAEP_OKTA_DOMAIN` | Okta domain — enables the Okta profile. |
| `AIP_CAEP_GOOGLE_ENABLED=true` | Enables the Google profile (opt-in: Google sends RISC account events, not full CAEP). |
| `AIP_CAEP_<NAME>_ISSUER` / `_JWKS_URL` / `_AUDIENCE` | Per-profile overrides (`NAME` = `ENTRA`, `OKTA`, `GOOGLE`). Audience is checked only when configured. |

How an event is applied: a `session-revoked` event naming a
`session_id` revokes that session; every other accepted event
revokes the user (all grants). The IdP subject is resolved to a
local user by OIDC subject first, then by email, across tenants.
An event for a subject the platform does not know is accepted
(202, `applied: false`, `note` explains why) and audited
(`signal_received`, deny) — retrying it would not help, so the
transmitter is not asked to. Verification rejects: unknown
issuer, missing/unknown kid, bad signature, wrong alg (RS256
only), expired token, iat more than 5 minutes in the future,
wrong audience (when configured), or an event type outside the
profile's allow-list. Latency (`received - issued`) is recorded
in OTEL like the control-plane receiver, against the same 10s
target.

Honest limits: Google supports RISC account events, not the full
CAEP set — a Google session revocation does not arrive as a CAEP
session event. Entra's CAEP transmitter must be enabled in the
tenant (Continuous Access Evaluation); Okta's SSF transmitter
must be configured to push to this endpoint. Neither IdP's
transmitter is exercised live in this repo — verification is
against generated RSA keys and a local JWKS server in tests.

## What is still stubbed

- No IdP CAEP receiver profiles beyond Entra/Okta/Google, and no
  IdP risk-event ingestion beyond the event types above.

## Shared revocation cache (v1.3)

The in-process cache is now the local-mode backend only. In
server mode (`DATABASE_URL` set) the hub consumer is a
`SharedRevocationCache` (`internal/signals/shared.go`) over the
`revocations` table: every `Broker.Revoke` records the
revocation there, and every `Exchange` consults the cache for
grant / session / agent / user before minting. A revoke on
replica A is therefore honoured immediately by replica B — even
a replica that missed the SSF signal, and even when B's own
store still shows the subject live (proved by
`TestRevocationCacheDeniesWithoutStoreSync`: two brokers over
separate in-memory stores, one shared cache — B denies after A
revokes). The cache keeps a hot in-process map of positives
only; a miss is never cached, so a revocation that lands a
millisecond later is still seen. A backend error fails closed
(deny). Recording failure never fails the revoke itself — the
store mutation already happened and is audited.

It complements v1.1's shared SSF replay store and outbox (retry
for receivers that were down): the outbox retries delivery, the
cache is durable, queryable revocation state for replicas.
