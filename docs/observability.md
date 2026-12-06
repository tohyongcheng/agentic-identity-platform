# Observability — OpenTelemetry (OTEL)

The platform is instrumented with OpenTelemetry (Apache-2.0, free /
open source). All wiring lives in `internal/observability/` — no
other package imports `go.opentelemetry.io` directly, so the
redaction rules, sampler and exporter choice are enforced in one
place.

The local observability backend is **ClickStack** (open source,
Apache-2.0): ClickHouse storage + OTel Collector + HyperDX UI
(+ MongoDB for accounts), in a single all-in-one image.
Traces, metrics and logs all land in one place — the HyperDX UI —
instead of traces alone in a traces-only backend.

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
{"status":"ok","mode":"server","version":"1.5.0",
 "observability":{"enabled":true,"exporter":"otlp",
  "endpoint":"clickstack:4318","sampler":"parentbased_always_on",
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

The ClickStack ingestion key is transport auth only: it is sent
as an OTLP header (`authorization`), never as a span attribute
and never logged. `TestOTLPHeadersSent` asserts the header
arrives at the collector; the redaction tests assert no secret
value appears in spans.

## Configuration

All standard OTEL env vars, plus one local fallback:

| Variable | Default | Meaning |
|---|---|---|
| `OTEL_EXPORTER_OTLP_ENDPOINT` | `""` (disabled) | OTLP/HTTP collector endpoint, e.g. `clickstack:4318` in Compose, `localhost:4318` standalone. Empty = no-op exporter. |
| `OTEL_EXPORTER_OTLP_HEADERS` | `""` | OTLP headers, `k1=v1,k2=v2`. ClickStack needs `authorization=<team API key>` — without it the collector refuses ingestion. |
| `AIP_OTEL_HEADERS` | `""` | Alias for `OTEL_EXPORTER_OTLP_HEADERS`, merged underneath it (the standard var wins on a key conflict). |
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

### Option B — ClickStack all-in-one (recommended local backend)

ClickStack bundles ClickHouse + the OTel Collector + the HyperDX
UI (+ MongoDB for accounts) in one image,
`docker.io/clickhouse/clickstack-all-in-one:2.42.0` (pinned in
`docker-compose.yml`). OTLP/gRPC on 4317, OTLP/HTTP on 4318,
HyperDX UI on 8080, ClickHouse HTTP on 8123.

Two things that catch people out:

1. **The collector's OTLP receivers only start once a team /
   account exists.** A fresh ClickStack accepts no telemetry
   until you create the first account in the UI.
2. **Ingestion requires an API key**, sent as a bare
   `authorization: <key>` header (a `Bearer` prefix is also
   accepted). Without it the collector refuses the export.

Mint the key (takes ~2 minutes):

1. Start ClickStack (Compose does this for you — see below —
   or standalone):
   ```sh
   docker run -d --name clickstack -p 8081:8080 -p 4317:4317 \
     -p 4318:4318 -p 8123:8123 \
     docker.io/clickhouse/clickstack-all-in-one:2.42.0
   ```
2. Open http://localhost:8081 (or 8080 standalone) and create
   the first account — this creates the first team.
3. In the HyperDX UI, go to **Team Settings → API Keys** (or
   Settings → API Keys, depending on version) and create a
   **team API key**. Copy it — it is shown once.
4. Point the server at ClickStack with the key as a header:
   ```sh
   OTEL_EXPORTER_OTLP_ENDPOINT=localhost:4318 \
   OTEL_EXPORTER_OTLP_INSECURE=true \
   OTEL_EXPORTER_OTLP_HEADERS="authorization=<your team API key>" \
     go run ./cmd/server --mode=local
   ```
   Never commit the key. In Compose, set it in `.env` or pass
   it on the command line (see below).

With Docker Compose the ClickStack service is already wired
(`clickstack`, UI on http://localhost:8081 — 8081 on the host
because the api already uses 8080 — OTLP on 4318, ClickHouse on
8123) and the api points at it by default; see
`docker-compose.yml` and `docs/deployment-compose.md`. The only
step Compose does not do for you is minting the key: after the
first `docker compose up`, open http://localhost:8081, create
the account/team, mint the key, then restart the api with the
header set:

```sh
OTEL_EXPORTER_OTLP_HEADERS="authorization=<key>" docker compose up -d api
```

Then exercise the API (dev login → exchange → gateway call, see
the repo README / e2e test) and open http://localhost:8081 —
search service `agentic-identity-platform`. Each request shows
as `HTTP POST /v1/exchange` with child spans `broker.exchange`
and, for gateway calls, `gateway.call`. Metrics appear under
the metrics explorer (counters `aip.*`, e.g.
`aip.http.requests`, `aip.broker.exchanges`); structured logs
arrive as OTEL logs with `trace_id` / `span_id` fields, so a log
line links back to its trace.

### Option C — any OTLP collector

Point `OTEL_EXPORTER_OTLP_ENDPOINT` at your collector
(Grafana Tempo, SigNoz, Honeycomb, …) with TLS on (leave
`OTEL_EXPORTER_OTLP_INSECURE` unset) and set
`OTEL_EXPORTER_OTLP_HEADERS` via your collector's auth if
needed. The exporter is OTLP/HTTP (`/v1/traces`, `/v1/metrics`).

## Querying ClickHouse directly

ClickStack stores everything in ClickHouse (HTTP on 8123).
Useful for checks the UI cannot do, and for retention queries:

```sh
# Traces for the platform service, latest first
curl -s 'http://localhost:8123/?query=SELECT%20Timestamp%2C%20ServiceName%2C%20SpanName%20FROM%20otel_traces%20WHERE%20ServiceName%20%3D%20%27agentic-identity-platform%27%20ORDER%20BY%20Timestamp%20DESC%20LIMIT%2010'

# Row counts per table (traces / metrics / logs)
curl -s 'http://localhost:8123/?query=SELECT%20table%2C%20count%28%29%20FROM%20system.tables%20WHERE%20database%20%3D%20%27default%27%20AND%20table%20LIKE%20%27otel_%25%27%20GROUP%20BY%20table'
```

Table names vary by ClickStack version — list them first
(`SHOW TABLES FROM default LIKE 'otel_%'`) if a query comes
back empty. The Compose volumes (`clickstack-data`,
`clickstack-ch`, `clickstack-logs`) persist ClickHouse data
across restarts; delete them (`docker compose down -v`) to
start ClickStack from scratch, including its accounts and API
keys.

Retention: ClickStack keeps data until the ClickHouse disk
fills or its TTLs expire; there is no retention UI in the
all-in-one image. For a long-lived deployment, set a TTL on
the `otel_*` tables or run a periodic `ALTER TABLE …
MODIFY TTL` — see the ClickHouse docs for the table layout of
your ClickStack version.

## Verifying live

```sh
# 1. Health reports OTEL status
curl -s localhost:8080/healthz | python3 -m json.tool

# 2. A request returns its trace ID
curl -s -D - -X POST localhost:8080/v1/exchange \
  -H 'Content-Type: application/json' -d '{...}' | grep -i x-trace-id

# 3. In ClickStack (Option B), the trace ID from step 2 is searchable
#    in the HyperDX UI and shows the full span tree with attributes.
#    If nothing appears: check the account/team exists, the API key
#    header is set (server logs show exporter errors on startup),
#    and the collector is reachable on 4318.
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
- No alerting rules / dashboards shipped (ClickStack saved
  searches / charts are a follow-up; the metric names above are
  the stable contract to build them on).
- The UI (`/ui`) static assets are served through the same
  middleware, so they are traced as HTTP requests — that is
  intentional, but it adds noise; filter by route in ClickStack.
