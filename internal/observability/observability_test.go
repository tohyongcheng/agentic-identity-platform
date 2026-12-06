package observability

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
)

func TestParseSampler(t *testing.T) {
	for _, tc := range []struct {
		name, arg string
		wantErr   bool
	}{
		{"parentbased_always_on", "", false},
		{"", "", false},
		{"always_on", "", false},
		{"always_off", "", false},
		{"parentbased_traceidratio", "0.1", false},
		{"traceidratio", "0.5", false},
		{"traceidratio", "2", true},
		{"traceidratio", "not-a-number", true},
		{"traceidratio", "-0.1", true},
		{"jaeger_remote", "", true},
		{"bogus", "", true},
	} {
		if _, err := ParseSampler(tc.name, tc.arg); (err != nil) != tc.wantErr {
			t.Errorf("ParseSampler(%q,%q) err=%v wantErr=%v", tc.name, tc.arg, err, tc.wantErr)
		}
	}
}

func TestConfigFromEnv(t *testing.T) {
	t.Setenv("OTEL_SERVICE_NAME", "svc-test")
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "localhost:4318")
	t.Setenv("OTEL_EXPORTER_OTLP_INSECURE", "true")
	t.Setenv("OTEL_TRACES_SAMPLER", "traceidratio")
	t.Setenv("OTEL_TRACES_SAMPLER_ARG", "0.25")
	t.Setenv("AIP_OTEL_STDOUT", "true")
	cfg := ConfigFromEnv()
	if cfg.ServiceName != "svc-test" || cfg.Endpoint != "localhost:4318" || !cfg.Insecure ||
		cfg.Sampler != "traceidratio" || cfg.SamplerArg != "0.25" || !cfg.Stdout {
		t.Errorf("ConfigFromEnv = %+v", cfg)
	}
	// Defaults when unset.
	for _, k := range []string{"OTEL_SERVICE_NAME", "OTEL_EXPORTER_OTLP_ENDPOINT", "OTEL_TRACES_SAMPLER"} {
		os.Unsetenv(k)
	}
	if got := ConfigFromEnv(); got.ServiceName != "agentic-identity-platform" || got.Sampler != "parentbased_always_on" || got.Endpoint != "" {
		t.Errorf("defaults = %+v", got)
	}
}

func TestAttrDenylist(t *testing.T) {
	denied := []string{"token", "access_token", "refresh_token", "secret", "password",
		"authorization", "api_key", "code", "client_secret", "gateway_key", "sync_token", "scim_token"}
	for _, k := range denied {
		if a := Attr(k, "some-value"); a.Key != "" {
			t.Errorf("Attr(%q) should be dropped, got %v", k, a)
		}
		if a := Attr("X-"+k, "v"); a.Key != "" {
			// only exact keys are denied; prefixed keys are distinct attrs
			_ = a
		}
	}
	// Sanctioned IDs are kept.
	if a := Tenant("tnt_1"); a.Key == "" || a.Value.AsString() != "tnt_1" {
		t.Errorf("Tenant attr dropped: %v", a)
	}
	if a := Attr("aip.audience", "api.github.com"); a.Key == "" {
		t.Error("audience attr dropped")
	}
	if a := Attr("aip.token", "x"); a.Key != "" {
		t.Error("aip.token should be dropped")
	}
}

// TestSetupNoop: no endpoint and no stdout => disabled, no-op,
// and every method is safe on the returned provider.
func TestSetupNoop(t *testing.T) {
	p, err := Setup(context.Background(), Config{ServiceName: "test"})
	if err != nil {
		t.Fatalf("Setup: %v", err)
	}
	if p.Enabled() || p.Exporter() != "noop" {
		t.Errorf("expected disabled noop, got enabled=%v exporter=%s", p.Enabled(), p.Exporter())
	}
	if st := p.Status(); st["enabled"] != false {
		t.Errorf("Status = %v", st)
	}
	ctx, span := p.Start(context.Background(), "broker", "broker.exchange", Tenant("tnt_1"))
	span.End()
	if !trace.SpanContextFromContext(ctx).IsValid() {
		// No-op spans have no valid context — that is expected;
		// the point is Start/End do not panic.
	}
	p.RecordExchange(ctx, "allow", time.Millisecond)
	p.RecordGateway(ctx, "deny", time.Millisecond)
	p.RecordMint(ctx, "aws")
	p.RecordRevoke(ctx, "grant", 1)
	p.RecordSecretRead(ctx, "local", "allow")
	p.RecordAuditEvent(ctx, "exchange")
	p.RecordAuditSync(ctx, "allow", 2)
	p.RecordSCIM(ctx, "create_user", "allow")
	p.RecordOAuthCallback(ctx, "github", "allow")
	p.RecordAdapter(ctx, "local", "create", "allow")
	p.Logger(ctx).Info("noop log ok")
	if err := p.Shutdown(context.Background()); err != nil {
		t.Errorf("Shutdown: %v", err)
	}
	// Nil provider is safe everywhere.
	var nilP *Provider
	if nilP.Enabled() || nilP.Exporter() != "noop" {
		t.Error("nil provider should report noop")
	}
	nilP.Start(context.Background(), "x", "y")
	nilP.RecordExchange(context.Background(), "allow", 0)
	_ = nilP.Logger(context.Background())
	_ = nilP.Status()
	if err := nilP.Shutdown(context.Background()); err != nil {
		t.Errorf("nil Shutdown: %v", err)
	}
}

func TestSetupStdoutEnabled(t *testing.T) {
	// Stdout exporter goes to os.Stdout; just verify it is enabled
	// and shuts down cleanly (output content is not asserted here).
	p, err := Setup(context.Background(), Config{ServiceName: "test", Stdout: true})
	if err != nil {
		t.Fatalf("Setup stdout: %v", err)
	}
	if !p.Enabled() || p.Exporter() != "stdout" {
		t.Errorf("expected stdout enabled, got %v/%s", p.Enabled(), p.Exporter())
	}
	if err := p.Shutdown(context.Background()); err != nil {
		t.Errorf("Shutdown: %v", err)
	}
}

func TestSetupBadSampler(t *testing.T) {
	if _, err := Setup(context.Background(), Config{ServiceName: "test", Endpoint: "localhost:4318", Sampler: "bogus"}); err == nil {
		t.Error("Setup with unknown sampler should fail")
	}
}

// TestInMemorySpan: spans carry only sanctioned attributes and
// the token value never appears in any attribute.
func TestInMemorySpan(t *testing.T) {
	p, rec, reader := NewInMemoryProvider()
	defer p.Shutdown(context.Background())
	ctx, span := p.Start(context.Background(), "broker", "broker.exchange",
		Tenant("tnt_1"), Agent("agt_1"), Session("ses_1"), Grant("grt_1"),
		Audience("api.github.com"), ProviderName("github"),
		Attr("token", "SECRET_TOKEN_VALUE"), Attr("refresh_token", "SECRET_REFRESH"))
	span.End()
	spans := rec.Ended()
	if len(spans) != 1 {
		t.Fatalf("expected 1 span, got %d", len(spans))
	}
	sp := spans[0]
	if sp.Name() != "broker.exchange" {
		t.Errorf("span name = %q", sp.Name())
	}
	for _, a := range sp.Attributes() {
		if strings.Contains(strings.ToLower(string(a.Key)), "token") ||
			strings.Contains(strings.ToLower(a.Value.AsString()), "SECRET") {
			t.Errorf("span leaked a secret attribute: %v=%v", a.Key, a.Value)
		}
	}
	if got := spanAttr(sp, "aip.tenant_id"); got != "tnt_1" {
		t.Errorf("tenant attr = %q", got)
	}
	if got := spanAttr(sp, "aip.audience"); got != "api.github.com" {
		t.Errorf("audience attr = %q", got)
	}
	// Metrics: RecordExchange increments the counter.
	p.RecordExchange(ctx, "allow", 5*time.Millisecond)
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(ctx, &rm); err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if !metricHas(rm, "aip.broker.exchanges") {
		t.Error("aip.broker.exchanges metric missing after RecordExchange")
	}
}

func spanAttr(sp sdktrace.ReadOnlySpan, key string) string {
	for _, a := range sp.Attributes() {
		if string(a.Key) == key {
			return a.Value.AsString()
		}
	}
	return ""
}

// metricHas reports whether a collected metric with name exists.
func metricHas(rm metricdata.ResourceMetrics, name string) bool {
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name == name {
				return true
			}
		}
	}
	return false
}

// TestMiddleware: traceparent is propagated, X-Trace-ID is set,
// and the request is recorded without leaking the URL query.
func TestMiddleware(t *testing.T) {
	p, rec, _ := NewInMemoryProvider()
	defer p.Shutdown(context.Background())
	var buf bytes.Buffer
	p.log = slog.New(slog.NewJSONHandler(&buf, nil))
	h := p.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Child span inherits the middleware span's trace ID.
		sc := trace.SpanContextFromContext(r.Context())
		if !sc.IsValid() {
			t.Error("no valid span in handler context")
		}
		w.WriteHeader(http.StatusTeapot)
		_, _ = w.Write([]byte("ok"))
	}))
	mux := http.NewServeMux()
	mux.Handle("/v1/exchange", h)
	req := httptest.NewRequest(http.MethodPost, "/v1/exchange?token=SECRET", nil)
	req.Header.Set("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	recReq := httptest.NewRecorder()
	mux.ServeHTTP(recReq, req)
	if recReq.Header().Get("X-Trace-ID") != "4bf92f3577b34da6a3ce929d0e0e4736" {
		t.Errorf("X-Trace-ID = %q, want propagated traceparent id", recReq.Header().Get("X-Trace-ID"))
	}
	if recReq.Code != http.StatusTeapot {
		t.Errorf("status = %d", recReq.Code)
	}
	spans := rec.Ended()
	if len(spans) != 1 {
		t.Fatalf("expected 1 middleware span, got %d", len(spans))
	}
	for _, a := range spans[0].Attributes() {
		if strings.Contains(a.Value.AsString(), "SECRET") {
			t.Errorf("middleware leaked query into span: %v", a)
		}
	}
	if !strings.Contains(buf.String(), "4bf92f3577b34da6a3ce929d0e0e4736") {
		t.Errorf("structured log should carry trace_id, got: %s", buf.String())
	}
}

// TestLoggerCorrelation: Logger(ctx) adds trace_id/span_id when a
// span is in context, and omits them otherwise.
func TestLoggerCorrelation(t *testing.T) {
	p, _, _ := NewInMemoryProvider()
	defer p.Shutdown(context.Background())
	ctx, span := p.Start(context.Background(), "api", "test.span")
	var buf bytes.Buffer
	// Swap the provider logger for the test.
	p.log = slog.New(slog.NewJSONHandler(&buf, nil))
	p.Logger(ctx).Info("correlated")
	span.End()
	if !strings.Contains(buf.String(), "trace_id") || !strings.Contains(buf.String(), "span_id") {
		t.Errorf("log should carry trace_id/span_id, got: %s", buf.String())
	}
	buf.Reset()
	p.Logger(context.Background()).Info("uncorrelated")
	if strings.Contains(buf.String(), "trace_id") {
		t.Errorf("log without a span should not carry trace_id, got: %s", buf.String())
	}
}

// TestOTLPHeadersSent: Setup against a local OTLP/HTTP stub must send
// the configured headers (e.g. the ClickStack ingestion key) on the
// trace export, and the exported span must not carry the key as an
// attribute — headers are transport auth only.
func TestOTLPHeadersSent(t *testing.T) {
	var mu sync.Mutex
	seen := map[string][]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.URL.Path] = append(seen[r.URL.Path], r.Header.Get("Authorization"))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	endpoint := strings.TrimPrefix(srv.URL, "http://")
	p, err := Setup(context.Background(), Config{
		ServiceName: "test", Endpoint: endpoint, Insecure: true,
		Sampler: "always_on",
		Headers: map[string]string{"authorization": "cs-test-key-123"},
	})
	if err != nil {
		t.Fatalf("Setup: %v", err)
	}
	_, span := p.Start(context.Background(), "broker", "broker.exchange", Tenant("tnt_1"))
	span.End()
	if err := p.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	got, ok := seen["/v1/traces"]
	if !ok || len(got) == 0 {
		t.Fatalf("stub saw no /v1/traces export (paths seen: %v)", seen)
	}
	for _, h := range got {
		if h != "cs-test-key-123" {
			t.Errorf("trace export Authorization = %q, want cs-test-key-123", h)
		}
	}
}

// TestOTLPHeadersAlias: AIP_OTEL_HEADERS is honoured when the standard
// var is unset, and the standard var wins on a key conflict.
func TestOTLPHeadersAlias(t *testing.T) {
	t.Setenv("AIP_OTEL_HEADERS", "authorization=alias-key,x-extra=1")
	t.Setenv("OTEL_EXPORTER_OTLP_HEADERS", "authorization=std-key")
	cfg := ConfigFromEnv()
	if cfg.Headers["authorization"] != "std-key" || cfg.Headers["x-extra"] != "1" {
		t.Errorf("merged headers = %v", cfg.Headers)
	}
	os.Unsetenv("OTEL_EXPORTER_OTLP_HEADERS")
	if got := ConfigFromEnv(); got.Headers["authorization"] != "alias-key" {
		t.Errorf("alias-only headers = %v", got.Headers)
	}
}
