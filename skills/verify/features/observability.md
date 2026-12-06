# OTEL observability

## Sub-features

- OpenTelemetry traces (HTTP middleware + broker/gateway/SCIM/
  audit-sync/sandbox spans), metrics, structured JSON logs
  correlated by trace/span ID (v0.4.0, `internal/observability`).
- `/healthz` reports an `observability` block (enabled,
  exporter, endpoint, sampler, service name).
- Disabled by default locally (no-op exporter, zero overhead);
  stdout exporter with `AIP_OTEL_STDOUT=true`.

## How to get to it (user POV)

An operator points the server at an OTLP collector (ClickStack
locally) and watches requests flow through exchange and gateway calls as
traces, with metrics per decision. Locally, they run with
`AIP_OTEL_STDOUT=true` and read spans from the log.

## Driving it with scripts/verify.sh

The harness starts the server with `AIP_OTEL_STDOUT=true`.
Proves it works: `/healthz` reports `exporter: stdout`; a
request returns an `X-Trace-ID` header; after an exchange, the
server log contains a `broker.exchange` span. The saved
`server.log` is the evidence — and it must contain no token
(the redaction rule is enforced in code and asserted in tests).

## Gotchas

- No live ClickStack run is possible in this VM (no container can
  start — runc `setns`) — the ClickStack steps in
  `docs/observability.md` are documented, not verified here. Do
  not claim a collector integration from the stdout check alone.
  The exporter-headers path is covered by
  `TestOTLPHeadersSent` (local OTLP/HTTP stub asserting the
  `authorization` header arrives).
- Postgres store, vault encrypt/decrypt, PDP evaluation and the
  SPIRE attestor have no spans yet — their latency sits inside
  the parent span. The harness does not check for them.
- A hard `kill -9` drops buffered spans; the harness kills the
  server with SIGTERM so the OTEL batcher flushes.
