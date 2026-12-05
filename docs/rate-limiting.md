# Rate limiting (spec §10, §22)

A hijacked agent must hit a ceiling in minutes, not run unbounded
until someone notices. The platform enforces token-bucket rate
limits at three scopes, on every exchange, mint and gateway call:

| Scope | Default | What it bounds |
|---|---|---|
| Agent | 60/min, burst 15 | All exchanges + machine-secret mints by one agent |
| Grant | 30/min, burst 8 | Exchanges against one delegation grant |
| Destination | 20/min, burst 5 | Gateway calls to one downstream host |

## Configuration

Limits come from the applicable policies (most restrictive wins).
A policy can only **narrow** the platform default, never widen it
— a policy claiming 10,000/min still gets the 60/min default.
Set them on a policy:

```json
{
  "rate_limit_per_minute": 30,
  "rate_limit_burst": 5,
  "rate_limit_per_grant_per_minute": 15,
  "rate_limit_per_destination_per_minute": 10
}
```

Zero means "unset": the default applies. The per-session call
budget (`max_calls_per_session`) still exists alongside these —
it bounds a session's lifetime total, the rate limits bound its
speed.

## Breach behaviour

A breach is **not** a silent denial:

- The exchange / gateway call returns **429** with a
  `Retry-After` header (seconds until one token refills).
- An audit event is written: action `rate_limit`, decision
  `deny`, detail `rate_limit_breach scope=<agent|grant|destination>
  limit=<n>/min retry_after=<duration>`.
- The metric `aip.rate_limit.breaches` increments, by scope —
  wire it to an alert. A burst of breaches from one agent is
  itself an incident signal.

## Status

`GET /v1/rate-limits?agent_id=&grant_id=&destination=` (tenant
admin / secops) reports remaining tokens per scope. `-1` means
unlimited (only when a scope has no limit configured, which never
happens with the defaults in place).

## Implementation

`internal/ratelimit`: a thread-safe token bucket per key
(`agent:<id>`, `grant:<id>`, `dest:<host>`), in-memory, refilled
at `PerMinute/60` per second, capped at `Burst`.

## Shared limiter (v1.3)

The in-process limiter is the local-mode default. In server mode
the broker wires a shared limiter so a per-agent ceiling is
enforced once across replicas, not once per replica
(`AIP_RATE_LIMIT_STORE=memory|postgres|redis`; default is
postgres when `DATABASE_URL` is set, memory otherwise):

- **Postgres** (`internal/ratelimit/postgres.go`, table
  `rate_limit_buckets`): `Allow` runs in a transaction that locks
  the bucket row (`SELECT ... FOR UPDATE`), so two replicas racing
  on the last token cannot both succeed. No extra service beyond
  the Postgres the platform already uses. This is the default
  shared backend.
- **Redis** (`internal/ratelimit/redis.go`, go-redis v9): the whole
  refill-check-consume step is one Lua script, atomic by Redis's
  single-threaded execution. Optional; use it when the deployment
  already runs Redis (`AIP_REDIS_ADDR`, default
  `127.0.0.1:6379`). Keys expire after 1h idle (a bucket idle that
  long would be full on refill anyway).

Both implement the `ratelimit.Limiter` interface, so the broker
(`Broker.RateLimiter`) does not know which backend it uses. Both
fail **closed** on a backend error: a shared limiter that silently
stopped limiting would be worse than a denied call, and the denial
is audited and metered like any other breach. Consequence: with a
shared limiter, Postgres/Redis is on the request path — keep it
healthy, or run the in-memory limiter and accept per-replica
ceilings.

Live-tested (`internal/ratelimit/shared_test.go`,
`internal/multireplica`): 20 concurrent attempts across two
limiter instances over one Postgres allow exactly 5 (burst);
same over live Redis 7. Bucket refills verified over time on
both backends.

## What is NOT limited yet

- SCIM, OIDC login and approval endpoints have no rate limit.
  They are authenticated and admin-gated, but a brute-force
  guard (e.g. per-IP) is still outstanding.
- There is no per-destination *volume* (bytes) limit, only a
  call-rate limit.
