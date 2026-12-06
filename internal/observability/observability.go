// Package observability is the single OTEL wiring point for the
// Agentic Identity Platform (spec §13, docs/observability.md).
//
// Everything else in the repo instruments through this package —
// never by importing go.opentelemetry.io directly. That keeps the
// redaction rules, sampler config and exporter choice in one place.
//
// Exporters (all free / open source, Apache-2.0):
//   - OTLP/HTTP to a collector (ClickStack, Grafana, SigNoz, …) when
//     OTEL_EXPORTER_OTLP_ENDPOINT is set. The local default backend
//     is ClickStack (see docs/observability.md); its collector needs
//     an ingestion API key, sent as the `authorization` OTLP header
//     (OTEL_EXPORTER_OTLP_HEADERS, or the AIP_OTEL_HEADERS alias).
//   - stdout trace/metric exporter when AIP_OTEL_STDOUT=true
//   - stdout trace/metric exporter when AIP_OTEL_STDOUT=true
//     (local debugging, no collector needed).
//   - No-op (OTEL no-op tracer/meter) when neither is set — the
//     default locally, so the server runs with zero OTEL overhead
//     and no network calls.
//
// Redaction (hard rule, enforced here): span attributes, metric
// labels and log fields must NEVER contain a secret, token,
// password, refresh token, authorisation header, OAuth code or
// API key — only IDs and names (tenant/team/agent/session/grant,
// audience host, provider name, tool, decision). Attr() drops
// any key on the denylist instead of recording it, so a caller
// mistake degrades to a missing attribute, never a leak. Tests
// in observability_test.go assert this.
package observability

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/exporters/stdout/stdoutmetric"
	"go.opentelemetry.io/otel/exporters/stdout/stdouttrace"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	semconv "go.opentelemetry.io/otel/semconv/v1.30.0"
	"go.opentelemetry.io/otel/trace"
)

// Config is the OTEL configuration, read from the standard OTEL
// env vars (plus the AIP_OTEL_STDOUT local fallback) by
// ConfigFromEnv. See docs/observability.md for the full table.
type Config struct {
	ServiceName string
	Endpoint    string // OTEL_EXPORTER_OTLP_ENDPOINT, e.g. localhost:4318 — "" = disabled
	Insecure    bool   // OTEL_EXPORTER_OTLP_INSECURE, true for a local collector
	Sampler     string // OTEL_TRACES_SAMPLER
	SamplerArg  string // OTEL_TRACES_SAMPLER_ARG (ratio for traceidratio)
	Stdout      bool   // AIP_OTEL_STDOUT — stdout exporter when no endpoint is set
	Disabled    bool   // OTEL_SDK_DISABLED
	// Headers are sent to the OTLP endpoint (OTEL_EXPORTER_OTLP_HEADERS,
	// "k1=v1,k2=v2") — e.g. an API key for a hosted collector. The
	// AIP_OTEL_HEADERS alias is merged underneath it (standard var
	// wins on a key conflict). ClickStack needs
	// "authorization=<team API key>" — without it the collector
	// refuses ingestion. Never put a secret in a span attribute;
	// headers are transport auth only and are never logged.
	Headers map[string]string
}

// ConfigFromEnv reads the standard OTEL env vars. Defaults:
// service "agentic-identity-platform", sampler
// parentbased_always_on, endpoint "" (disabled / no-op).
func ConfigFromEnv() Config {
	return Config{
		ServiceName: envOr("OTEL_SERVICE_NAME", "agentic-identity-platform"),
		Endpoint:    os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT"),
		Insecure:    envOr("OTEL_EXPORTER_OTLP_INSECURE", "") == "true",
		Sampler:     envOr("OTEL_TRACES_SAMPLER", "parentbased_always_on"),
		SamplerArg:  os.Getenv("OTEL_TRACES_SAMPLER_ARG"),
		Stdout:      os.Getenv("AIP_OTEL_STDOUT") == "true",
		Disabled:    os.Getenv("OTEL_SDK_DISABLED") == "true",
		Headers:     mergeHeaders(parseHeaders(os.Getenv("AIP_OTEL_HEADERS")), parseHeaders(os.Getenv("OTEL_EXPORTER_OTLP_HEADERS"))),
	}
}

// mergeHeaders merges alias headers underneath standard headers:
// the standard var wins on a key conflict.
func mergeHeaders(alias, standard map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range alias {
		out[k] = v
	}
	for k, v := range standard {
		out[k] = v
	}
	return out
}

// parseHeaders parses "k1=v1,k2=v2" (malformed pairs are dropped).
func parseHeaders(s string) map[string]string {
	out := map[string]string{}
	for _, pair := range strings.Split(s, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(pair), "=")
		if ok && k != "" {
			out[k] = v
		}
	}
	return out
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// ParseSampler maps the OTEL_TRACES_SAMPLER name to a sampler.
// Unknown names are an error — fail at startup, never silently
// fall back to a different sampling rate.
func ParseSampler(name, arg string) (sdktrace.Sampler, error) {
	ratio := 1.0
	if arg != "" {
		r, err := strconv.ParseFloat(arg, 64)
		if err != nil || r < 0 || r > 1 {
			return nil, fmt.Errorf("observability: OTEL_TRACES_SAMPLER_ARG %q is not a ratio in [0,1]", arg)
		}
		ratio = r
	}
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "parentbased_always_on":
		return sdktrace.ParentBased(sdktrace.AlwaysSample()), nil
	case "always_on":
		return sdktrace.AlwaysSample(), nil
	case "always_off":
		return sdktrace.NeverSample(), nil
	case "parentbased_traceidratio":
		return sdktrace.ParentBased(sdktrace.TraceIDRatioBased(ratio)), nil
	case "traceidratio":
		return sdktrace.TraceIDRatioBased(ratio), nil
	case "parentbased_always_off":
		return sdktrace.ParentBased(sdktrace.NeverSample()), nil
	default:
		return nil, fmt.Errorf("observability: unknown OTEL_TRACES_SAMPLER %q (parentbased_always_on|always_on|always_off|parentbased_traceidratio|traceidratio|parentbased_always_off)", name)
	}
}

// denylisted attribute keys — values for these are secrets, never
// telemetry. Attr() drops them.
var denylistedKeys = map[string]bool{
	"token": true, "access_token": true, "refresh_token": true,
	"secret": true, "password": true, "authorization": true,
	"api_key": true, "apikey": true, "code": true, "client_secret": true,
	"session_secret": true, "gateway_key": true, "sync_token": true,
	"scim_token": true, "bearer": true,
}

// Attr builds a span/log attribute, dropping denylisted keys and
// empty values. A key is denied if it, or any dot-separated
// segment of it (so "aip.token" is denied like "token"), is on
// the denylist. Use the typed helpers below for the common IDs.
func Attr(key, value string) attribute.KeyValue {
	if value == "" {
		return attribute.KeyValue{}
	}
	for _, seg := range strings.Split(strings.ToLower(key), ".") {
		if denylistedKeys[seg] {
			return attribute.KeyValue{}
		}
	}
	return attribute.String(key, value)
}

// Typed attribute helpers — the only sanctioned span attributes.
// They exist so callers never invent a key that could carry a
// secret, and so tests can assert the allowlist.
func Tenant(v string) attribute.KeyValue       { return Attr("aip.tenant_id", v) }
func Team(v string) attribute.KeyValue         { return Attr("aip.team_id", v) }
func Agent(v string) attribute.KeyValue        { return Attr("aip.agent_id", v) }
func Session(v string) attribute.KeyValue      { return Attr("aip.session_id", v) }
func Grant(v string) attribute.KeyValue        { return Attr("aip.grant_id", v) }
func User(v string) attribute.KeyValue         { return Attr("aip.user_id", v) }
func Audience(v string) attribute.KeyValue     { return Attr("aip.audience", v) }
func ProviderName(v string) attribute.KeyValue { return Attr("aip.provider", v) }
func Tool(v string) attribute.KeyValue         { return Attr("aip.tool", v) }
func Decision(v string) attribute.KeyValue     { return Attr("aip.decision", v) }
func Adapter(v string) attribute.KeyValue      { return Attr("aip.adapter", v) }
func Operation(v string) attribute.KeyValue {
	return Attr("aip.operation", v)
}

// Provider is a configured OTEL setup: tracer + meter providers,
// the metrics instruments, and a trace-correlated JSON logger.
// A nil *Provider is safe: every method no-ops.
type Provider struct {
	cfg     Config
	tp      *sdktrace.TracerProvider
	mp      *sdkmetric.MeterProvider
	metrics *Metrics
	log     *slog.Logger
	mu      sync.Mutex
	closed  bool
}

// Metrics holds the instruments. All counters/histograms are
// created once in Setup; a no-op meter makes them harmless when
// OTEL is disabled.
type Metrics struct {
	HTTPRequests   metric.Int64Counter
	HTTPDuration   metric.Float64Histogram
	Exchanges      metric.Int64Counter
	ExchangeDur    metric.Float64Histogram
	Mints          metric.Int64Counter
	Revokes        metric.Int64Counter
	GatewayCalls   metric.Int64Counter
	GatewayDur     metric.Float64Histogram
	SecretReads    metric.Int64Counter
	AuditEvents    metric.Int64Counter
	AuditSyncs     metric.Int64Counter
	Errors         metric.Int64Counter
	SCIMOps        metric.Int64Counter
	OAuthCallbacks metric.Int64Counter
	AdapterOps     metric.Int64Counter
	// v0.4b: rate-limit breaches, proof-token verifications and
	// exception-token mints.
	RateLimitBreaches  metric.Int64Counter
	ProofVerifications metric.Int64Counter
	ExceptionTokens    metric.Int64Counter
	// RevocationLatency is the SSF/CAEP propagation latency
	// (received - issued) in ms, by event type (v0.4d).
	RevocationLatency  metric.Float64Histogram
	SignalsTransmitted metric.Int64Counter
}

func newMetrics(m metric.Meter) (*Metrics, error) {
	var err error
	mk := func(name, desc string) metric.Int64Counter {
		c, e := m.Int64Counter(name, metric.WithDescription(desc))
		if e != nil {
			err = e
		}
		return c
	}
	mh := func(name, desc, unit string) metric.Float64Histogram {
		h, e := m.Float64Histogram(name, metric.WithDescription(desc), metric.WithUnit(unit))
		if e != nil {
			err = e
		}
		return h
	}
	mt := &Metrics{
		HTTPRequests:       mk("aip.http.requests", "HTTP requests by method, route and status"),
		HTTPDuration:       mh("aip.http.duration", "HTTP request duration", "ms"),
		Exchanges:          mk("aip.broker.exchanges", "Token exchanges by result"),
		ExchangeDur:        mh("aip.broker.exchange.duration", "Token exchange duration", "ms"),
		Mints:              mk("aip.broker.mints", "Machine-secret leases minted by kind"),
		Revokes:            mk("aip.broker.revokes", "Revocations by kind"),
		GatewayCalls:       mk("aip.gateway.calls", "Gateway calls by decision"),
		GatewayDur:         mh("aip.gateway.duration", "Gateway upstream call duration", "ms"),
		SecretReads:        mk("aip.secrets.reads", "Broker secret reads by provider and result"),
		AuditEvents:        mk("aip.audit.events", "Audit events appended by action"),
		AuditSyncs:         mk("aip.audit.syncs", "Audit sync batches by result"),
		Errors:             mk("aip.errors", "Errors by component and operation"),
		SCIMOps:            mk("aip.scim.operations", "SCIM operations by operation and result"),
		OAuthCallbacks:     mk("aip.oauth.callbacks", "OAuth callbacks by provider and result"),
		AdapterOps:         mk("aip.adapters.operations", "Sandbox adapter operations by adapter and operation"),
		RateLimitBreaches:  mk("aip.rate_limit.breaches", "Rate-limit breaches by scope"),
		ProofVerifications: mk("aip.proof.verifications", "Proof-token verifications by type and result"),
		ExceptionTokens:    mk("aip.tokens.exceptions", "Exception-token mints by result"),
		RevocationLatency:  mh("aip.revocation.latency", "SSF/CAEP revocation propagation latency", "ms"),
		SignalsTransmitted: mk("aip.signals.transmitted", "SSF/CAEP signals transmitted by event type and result"),
	}
	return mt, err
}

// Setup builds the OTEL providers from cfg. With no endpoint and
// no stdout it returns a no-op provider (Enabled() == false) —
// the server still runs, traces are dropped, metrics are no-ops.
func Setup(ctx context.Context, cfg Config) (*Provider, error) {
	if cfg.Disabled || (cfg.Endpoint == "" && !cfg.Stdout) {
		p := &Provider{cfg: cfg, log: newLogger()}
		p.metrics, _ = newMetrics(otel.GetMeterProvider().Meter("aip"))
		return p, nil
	}
	sampler, err := ParseSampler(cfg.Sampler, cfg.SamplerArg)
	if err != nil {
		return nil, err
	}
	res, err := resource.New(ctx,
		resource.WithAttributes(
			semconv.ServiceName(cfg.ServiceName),
			semconv.ServiceVersion(Version),
		),
		resource.WithSchemaURL(semconv.SchemaURL),
	)
	if err != nil {
		return nil, fmt.Errorf("observability: resource: %w", err)
	}
	p := &Provider{cfg: cfg, log: newLogger()}
	var tpOpts []sdktrace.TracerProviderOption
	tpOpts = append(tpOpts, sdktrace.WithResource(res), sdktrace.WithSampler(sampler))
	var mpOpts []sdkmetric.Option
	mpOpts = append(mpOpts, sdkmetric.WithResource(res))
	if cfg.Stdout && cfg.Endpoint == "" {
		texp, err := stdouttrace.New(stdouttrace.WithWriter(os.Stdout))
		if err != nil {
			return nil, fmt.Errorf("observability: stdout trace exporter: %w", err)
		}
		tpOpts = append(tpOpts, sdktrace.WithBatcher(texp))
		mexp, err := stdoutmetric.New(stdoutmetric.WithWriter(os.Stdout))
		if err != nil {
			return nil, fmt.Errorf("observability: stdout metric exporter: %w", err)
		}
		mpOpts = append(mpOpts, sdkmetric.WithReader(sdkmetric.NewPeriodicReader(mexp, sdkmetric.WithInterval(10*time.Second))))
	} else {
		texp, err := otlptracehttp.New(ctx, otlpTraceOpts(cfg)...)
		if err != nil {
			return nil, fmt.Errorf("observability: OTLP trace exporter: %w", err)
		}
		tpOpts = append(tpOpts, sdktrace.WithBatcher(texp))
		mexp, err := otlpmetrichttp.New(ctx, otlpMetricOpts(cfg)...)
		if err != nil {
			return nil, fmt.Errorf("observability: OTLP metric exporter: %w", err)
		}
		mpOpts = append(mpOpts, sdkmetric.WithReader(sdkmetric.NewPeriodicReader(mexp, sdkmetric.WithInterval(10*time.Second))))
	}
	p.tp = sdktrace.NewTracerProvider(tpOpts...)
	p.mp = sdkmetric.NewMeterProvider(mpOpts...)
	otel.SetTracerProvider(p.tp)
	otel.SetMeterProvider(p.mp)
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{}, propagation.Baggage{}))
	mt, err := newMetrics(p.mp.Meter("aip"))
	if err != nil {
		return nil, fmt.Errorf("observability: metrics: %w", err)
	}
	p.metrics = mt
	return p, nil
}

func otlpTraceOpts(cfg Config) []otlptracehttp.Option {
	opts := []otlptracehttp.Option{}
	if cfg.Endpoint != "" {
		opts = append(opts, otlptracehttp.WithEndpoint(cfg.Endpoint))
	}
	if cfg.Insecure {
		opts = append(opts, otlptracehttp.WithInsecure())
	}
	if len(cfg.Headers) > 0 {
		opts = append(opts, otlptracehttp.WithHeaders(cfg.Headers))
	}
	return opts
}

func otlpMetricOpts(cfg Config) []otlpmetrichttp.Option {
	opts := []otlpmetrichttp.Option{}
	if cfg.Endpoint != "" {
		opts = append(opts, otlpmetrichttp.WithEndpoint(cfg.Endpoint))
	}
	if cfg.Insecure {
		opts = append(opts, otlpmetrichttp.WithInsecure())
	}
	if len(cfg.Headers) > 0 {
		opts = append(opts, otlpmetrichttp.WithHeaders(cfg.Headers))
	}
	return opts
}

// Version is the platform version reported as service.version.
const Version = "1.5.0"

func newLogger() *slog.Logger {
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
}

// Enabled reports whether traces/metrics are actually exported
// (endpoint or stdout configured, and not disabled).
func (p *Provider) Enabled() bool {
	if p == nil {
		return false
	}
	return !p.cfg.Disabled && (p.cfg.Endpoint != "" || p.cfg.Stdout)
}

// Exporter reports which exporter is active: "otlp", "stdout" or "noop".
func (p *Provider) Exporter() string {
	if p == nil || !p.Enabled() {
		return "noop"
	}
	if p.cfg.Endpoint != "" {
		return "otlp"
	}
	return "stdout"
}

// Status is the /healthz observability block.
func (p *Provider) Status() map[string]any {
	if p == nil {
		return map[string]any{"enabled": false, "exporter": "noop", "service_name": "agentic-identity-platform"}
	}
	return map[string]any{
		"enabled": p.Enabled(), "exporter": p.Exporter(),
		"endpoint": p.cfg.Endpoint, "sampler": p.cfg.Sampler,
		"service_name": p.cfg.ServiceName,
	}
}

// Tracer returns a tracer for a component (e.g. "broker").
// It uses this provider's tracer provider when configured, so
// tests with NewInMemoryProvider record spans without touching
// the global provider; otherwise it falls back to the global.
func (p *Provider) Tracer(component string) trace.Tracer {
	name := "github.com/tohyongcheng/agentic-identity-platform/internal/" + component
	if p != nil && p.tp != nil {
		return p.tp.Tracer(name)
	}
	return otel.Tracer(name)
}

// NewInMemoryProvider builds a provider that records spans and
// metrics in memory. It is for tests (and local debugging via
// the returned recorder/reader) — production code uses Setup.
// It does not touch the global OTEL providers.
func NewInMemoryProvider() (*Provider, *tracetest.SpanRecorder, *sdkmetric.ManualReader) {
	rec := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec))
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	p := &Provider{cfg: Config{ServiceName: "test"}, tp: tp, mp: mp, log: newLogger()}
	mt, _ := newMetrics(mp.Meter("aip"))
	p.metrics = mt
	return p, rec, reader
}

// Start begins a span. Attributes pass through Attr() redaction.
// The returned span must be Ended by the caller.
func (p *Provider) Start(ctx context.Context, component, name string, attrs ...attribute.KeyValue) (context.Context, trace.Span) {
	if p == nil {
		return otel.Tracer("aip").Start(ctx, name)
	}
	return p.Tracer(component).Start(ctx, name, trace.WithAttributes(filterAttrs(attrs)...))
}

func filterAttrs(attrs []attribute.KeyValue) []attribute.KeyValue {
	out := make([]attribute.KeyValue, 0, len(attrs))
	for _, a := range attrs {
		if a.Key == "" {
			continue
		}
		out = append(out, a)
	}
	return out
}

// RecordError records err on the span and increments the error
// counter. Never pass a secret-bearing error value here — errors
// from token minting are recorded by message class only; callers
// must pass a sanitised error (e.g. ErrGrantRevoked), not the
// raw provider error containing a token.
func (p *Provider) RecordError(ctx context.Context, span trace.Span, component, operation string, err error) {
	if err == nil {
		return
	}
	if span != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
	}
	if p != nil && p.metrics != nil {
		p.metrics.Errors.Add(ctx, 1,
			metric.WithAttributes(Attr("aip.component", component), Attr("aip.operation", operation)))
	}
}

// Logger returns a JSON logger correlated with the span in ctx:
// trace_id / span_id are added when the context carries a valid
// span. Use it instead of log.Printf in instrumented code.
func (p *Provider) Logger(ctx context.Context) *slog.Logger {
	if p == nil {
		return newLogger()
	}
	sc := trace.SpanContextFromContext(ctx)
	if !sc.IsValid() {
		return p.log
	}
	return p.log.With("trace_id", sc.TraceID().String(), "span_id", sc.SpanID().String())
}

// Metrics returns the instruments (nil-safe: callers must check).
func (p *Provider) Metrics() *Metrics {
	if p == nil {
		return nil
	}
	return p.metrics
}

// Shutdown flushes spans/metrics. Call it on server exit; a nil
// provider is a no-op. Errors are returned, not logged, so the
// caller decides.
func (p *Provider) Shutdown(ctx context.Context) error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	p.closed = true
	var errs []error
	if p.tp != nil {
		if err := p.tp.Shutdown(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	if p.mp != nil {
		if err := p.mp.Shutdown(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
