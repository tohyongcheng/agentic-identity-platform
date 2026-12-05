# Observability — OpenTelemetry (OTEL)

The platform is instrumented with OpenTelemetry (Apache-2.0, free /
open source). All wiring lives in `internal/observability/` — no
other package imports `go.opentelemetry.io` directly, so the
redaction rules, sampler and exporter choice are enforced in one
place.

## What existed before

Nothing. Before this change the only telemetry was unstructured
`log.Printf` in `cmd/server` (startup lines, a few warnings) and
the audit log in the store. There were no traces, no metrics, no
trace/span correlation, and `/healthz` reported only `status` /
`mode` / `version`.

## What is observed now

| Area | How |
|---|---|
| Every HTTP request | Middleware span `HTTP <method> <route>` (W3C `traceparent` extracted, so an upstream trace continues into the server), `X-Trace-ID` response header, `aip.http.requests` counter + `aip.http.duration` histogram. Route labels use the ServeMux pattern, never the raw path, so IDs do not explode metric cardinality. |
| Broker exchange / mint / revoke | Spans `broker.exchange`, `broker.mint_lease`, `broker.revoke` with tenant/agent/session/grant/audience/tool attributes; `aip.broker.exchanges` (+duration), `aip.broker.mints`, `aip.broker.revokes`, `aip.errors` counters. |
| Broker secret reads | Span `broker.read_secret` + `aip.secrets.reads` (provider + result only; the secret name is not recorded). |
| Gateway calls | Span `gateway.call` (child of the HTTP span) + `aip.gateway.calls` / `aip.gateway.duration` by decision (allow / deny / error). The access token is never recorded. |
| OAuth callback | Span `oauth.callback` + `aip.oauth.callbacks` by provider/result. The code and refresh token are never recorded. |
| SCIM | Spans `scim.create_user` / `scim.patch_user` / `scim.delete_user` + `aip.scim.operations`. User/team IDs only — never an email address. |
| Audit sync | Span `auditsync.sync` + `aip.audit.syncs` (accepted count, result). Team-server host only — no token. |
| Sandbox adapters | Spans `sandbox.create` / `sandbox.destroy` in the API handlers + `aip.adapters.operations` by adapter/operation/result. |
| Audit events | `aip.audit.events` counter by action (in the metrics package; wired from the broker/audit paths above). |
| Structured logs | `observability.Logger(ctx)` is a JSON `slog` logger that adds `trace_id` / `span_id` when the context carries a span. The HTTP middleware logs each request this way. |

`/healthz` now reports an `observability` block:

```json
{"status":"ok","mode":"server","version":"0.4.0",
 "observability":{"enabled":true,"exporter":"otlp",
  "endpoint":"localhost:4318","sampler":"parentbased_always_on",
  "service_name":"agentic-identity-platform"}}
```

## Redaction — the hard rule

Span attributes, metric labels and log fields must NEVER contain
a secret, token, password, refresh token, authorisation header,
OAuth code or API key. Only IDs and names: tenant/team/agent/
session/grant/user IDs, audience host, provider name, tool,
decision, adapter name.

Enforcement:
- `observability.Attr()` drops any key on the denylist
  (`token`, `access_token`, `refresh_token`, `secret`, `password`,
  `authorization`, `api_key`, `code`, `client_secret`,
  `gateway_key`, `sync_token`, `scim_token`, …) — a caller
  mistake degrades to a missing attribute, never a leak.
- Typed helpers (`Tenant()`, `Agent()`, `Session()`, `Grant()`,
  `Audience()`, `Provider()`, …) are the only sanctioned keys.
- `observability_test.go` asserts the denylist and that a span
  created with a token value contains no secret attribute.

## Configuration

All standard OTEL env vars, plus one local fallback:

| Variable | Default | Meaning |
|---|---|---|
| `OTEL_EXPORTER_OTLP_ENDPOINT` | `""` (disabled) | OTLP/HTTP collector endpoint, e.g. `localhost:4318`. Empty = no-op exporter. |
| `OTEL_SERVICE_NAME` | `agentic-identity-platform` | `service.name` resource attribute. |
| `OTEL_EXPORTER_OTLP_INSECURE` | `false` | `true` for a local collector without TLS. |
| `OTEL_TRACES_SAMPLER` | `parentbased_always_on` | `always_on` / `always_off` / `parentbased_traceidratio` / `traceidratio` / `parentbased_always_off`. Unknown names fail at startup. |
| `OTEL_TRACES_SAMPLER_ARG` | — | Ratio in `[0,1]` for the `*traceidratio` samplers. |
| `OTEL_SDK_DISABLED` | `false` | `true` disables OTEL entirely. |
| `AIP_OTEL_STDOUT` | `false` | `true` prints spans + metrics to stdout (no collector needed). Only used when no endpoint is set. |

Disabled by default locally: with no endpoint and no stdout the
server runs with the OTEL no-op tracer/meter — zero OTEL overhead,
no network calls. Unknown sampler names are a startup error,
never a silent fallback.

The server shuts down gracefully on SIGINT/SIGTERM (HTTP server
shutdown + OTEL provider shutdown), so buffered spans/metrics
are flushed. A hard `kill -9` still drops buffered telemetry —
that is inherent to batching, not a bug; use the 10s periodic
metric reader / short batch timeouts if that matters.

## Running it locally

### Option A — stdout (no collector, quickest)

```sh
AIP_OTEL_STDOUT=true go run ./cmd/server --mode=local
curl localhost:8080/healthz   # observability.exporter == "stdout"
```

Spans are printed as JSON to stdout. Good for checking that a
request actually creates spans; not for production.

### Option B — Jaeger all-in-one (recommended local backend)

```sh
docker run -d --name jaeger -p 16686:16686 -p 4318:4318 \
  jaegertracing/all-in-one:latest
OTEL_EXPORTER_OTLP_ENDPOINT=localhost:4318 \
OTEL_EXPORTER_OTLP_INSECURE=true \
  go run ./cmd/server --mode=local
```

Then exercise the API (dev login → exchange → gateway call, see
the repo README / e2e test) and open http://localhost:16686 —
search service `agentic-identity-platform`. Each request shows
as `HTTP POST /v1/exchange` with child spans `broker.exchange`
and, for gateway calls, `gateway.call`.

The `docker-compose.yml` in the repo also wires a Jaeger service
(`jaeger`, UI on 16686) and points the API at it by default; see
its comments. (Docker Compose itself is untested in this VM —
no Docker here.)

### Option C — any OTLP collector

Point `OTEL_EXPORTER_OTLP_ENDPOINT` at your collector
(Grafana Tempo, SigNoz, Honeycomb, …) with TLS on (leave
`OTEL_EXPORTER_OTLP_INSECURE` unset) and set
`OTEL_EXPORTER_OTLP_HEADERS` via your collector's auth if
needed. The exporter is OTLP/HTTP (`/v1/traces`, `/v1/metrics`).

## Verifying live

```sh
# 1. Health reports OTEL status
curl -s localhost:8080/healthz | python3 -m json.tool

# 2. A request returns its trace ID
curl -s -D - -X POST localhost:8080/v1/exchange \
  -H 'Content-Type: application/json' -d '{...}' | grep -i x-trace-id

# 3. In Jaeger (Option B), the trace ID from step 2 is searchable
#    and shows the full span tree with attributes.
```

## Still not observed

- The Postgres store, vault encrypt/decrypt, PDP (OPA/Cedar)
  evaluation and the SPIRE attestor have no spans yet — they run
  inside broker/API spans, so their latency is included in the
  parent, but there is no per-call breakdown. (Next step.)
- No exemplars linking metrics to traces, and no OTEL log
  exporter — logs go to stdout as JSON with `trace_id` /
  `span_id` fields, which your collector can correlate, but
  they are not shipped via OTLP.
- No alerting rules / dashboards shipped (Jaeger/Grafana
  dashboards are a follow-up; the metric names above are the
  stable contract to build them on).
- The UI (`/ui`) static assets are served through the same
  middleware, so they are traced as HTTP requests — that is
  intentional, but it adds noise; filter by route in Jaeger.
