# SSF / CAEP real-time revocation — v0.4d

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

## What is still stubbed

- No IdP-specific consumer: `AIP_SSF_RECEIVERS` is a generic
  webhook list; there is no Entra/Okta CAEP receiver profile
  yet, and no IdP risk-event ingestion (IdP → this server is
  only via `POST /v1/signals/receive` with the shared secret).
- Provider-side token revocation on revoke (e.g. GitHub
  `DELETE /applications/{client_id}/token`) is still a v0.4
  item, not part of this release.
- The revocation cache is per-process: a gateway replica that
  never receives the signal does not see it until it re-reads
  the broker. The broker remains the source of truth for
  `Exchange`; the cache is a fast path for replicas.
