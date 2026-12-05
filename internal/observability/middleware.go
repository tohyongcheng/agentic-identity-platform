package observability

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/propagation"
	semconv "go.opentelemetry.io/otel/semconv/v1.30.0"
	"go.opentelemetry.io/otel/trace"
)

// statusWriter captures the status code for the middleware.
type statusWriter struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (w *statusWriter) WriteHeader(code int) {
	if !w.wrote {
		w.status = code
		w.wrote = true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(b)
}

// Middleware traces every HTTP request and records request
// count/latency metrics. It extracts the incoming W3C traceparent
// (so a gateway/collector trace continues into the server) and
// returns the trace ID in an X-Trace-ID response header so a
// caller can correlate a response with its trace.
//
// Route labels use the ServeMux pattern (r.Pattern(), Go 1.22+),
// never the raw URL path — raw paths would explode metric
// cardinality with IDs.
func (p *Provider) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		ctx := otel.GetTextMapPropagator().Extract(r.Context(), propagation.HeaderCarrier(r.Header))
		route := r.Pattern
		if route == "" {
			route = r.URL.Path
		}
		if p == nil {
			next.ServeHTTP(w, r)
			return
		}
		ctx, span := p.Start(ctx, "api", "HTTP "+r.Method+" "+route,
			Attr("http.method", r.Method),
			Attr("http.route", route),
			attribute.String(string(semconv.HTTPRequestMethodKey), r.Method),
		)
		defer span.End()
		if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
			w.Header().Set("X-Trace-ID", sc.TraceID().String())
		}
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sw, r.WithContext(ctx))
		dur := time.Since(start)
		span.SetAttributes(
			attribute.Int("http.response.status_code", sw.status),
			attribute.Int64("http.server.request.duration_ms", dur.Milliseconds()),
		)
		if sw.status >= 500 {
			span.SetStatus(codes.Error, http.StatusText(sw.status))
		}
		if m := p.Metrics(); m != nil {
			attrs := []attribute.KeyValue{
				Attr("http.method", r.Method),
				Attr("http.route", route),
				Attr("http.status_code", strconv.Itoa(sw.status)),
			}
			m.HTTPRequests.Add(ctx, 1, metric.WithAttributes(attrs...))
			m.HTTPDuration.Record(ctx, float64(dur.Milliseconds()),
				metric.WithAttributes(Attr("http.method", r.Method), Attr("http.route", route)))
		}
		p.Logger(ctx).Info("http request",
			"method", r.Method, "route", route, "status", sw.status,
			"duration_ms", dur.Milliseconds())
	})
}

// --- metric record helpers (nil-safe) ---

func (p *Provider) RecordExchange(ctx context.Context, result string, dur time.Duration) {
	if p == nil || p.metrics == nil {
		return
	}
	p.metrics.Exchanges.Add(ctx, 1, metric.WithAttributes(Attr("aip.result", result)))
	p.metrics.ExchangeDur.Record(ctx, float64(dur.Milliseconds()),
		metric.WithAttributes(Attr("aip.result", result)))
}

func (p *Provider) RecordMint(ctx context.Context, kind string) {
	if p == nil || p.metrics == nil {
		return
	}
	p.metrics.Mints.Add(ctx, 1, metric.WithAttributes(Attr("aip.kind", kind)))
}

func (p *Provider) RecordRevoke(ctx context.Context, kind string, n int) {
	if p == nil || p.metrics == nil {
		return
	}
	p.metrics.Revokes.Add(ctx, int64(n), metric.WithAttributes(Attr("aip.kind", kind)))
}

func (p *Provider) RecordGateway(ctx context.Context, decision string, dur time.Duration) {
	if p == nil || p.metrics == nil {
		return
	}
	p.metrics.GatewayCalls.Add(ctx, 1, metric.WithAttributes(Decision(decision)))
	p.metrics.GatewayDur.Record(ctx, float64(dur.Milliseconds()),
		metric.WithAttributes(Decision(decision)))
}

func (p *Provider) RecordSecretRead(ctx context.Context, provider, result string) {
	if p == nil || p.metrics == nil {
		return
	}
	p.metrics.SecretReads.Add(ctx, 1, metric.WithAttributes(ProviderName(provider), Attr("aip.result", result)))
}

func (p *Provider) RecordAuditEvent(ctx context.Context, action string) {
	if p == nil || p.metrics == nil {
		return
	}
	p.metrics.AuditEvents.Add(ctx, 1, metric.WithAttributes(Attr("aip.action", action)))
}

func (p *Provider) RecordAuditSync(ctx context.Context, result string, n int) {
	if p == nil || p.metrics == nil {
		return
	}
	p.metrics.AuditSyncs.Add(ctx, int64(n), metric.WithAttributes(Attr("aip.result", result)))
}

func (p *Provider) RecordSCIM(ctx context.Context, operation, result string) {
	if p == nil || p.metrics == nil {
		return
	}
	p.metrics.SCIMOps.Add(ctx, 1, metric.WithAttributes(Operation(operation), Attr("aip.result", result)))
}

func (p *Provider) RecordOAuthCallback(ctx context.Context, provider, result string) {
	if p == nil || p.metrics == nil {
		return
	}
	p.metrics.OAuthCallbacks.Add(ctx, 1, metric.WithAttributes(ProviderName(provider), Attr("aip.result", result)))
}

func (p *Provider) RecordAdapter(ctx context.Context, adapter, operation, result string) {
	if p == nil || p.metrics == nil {
		return
	}
	p.metrics.AdapterOps.Add(ctx, 1, metric.WithAttributes(Adapter(adapter), Operation(operation), Attr("aip.result", result)))
}

// RecordRateLimitBreach records a rate-limit breach. The scope is
// agent/grant/destination; the key itself is never recorded (it
// contains IDs) — only the scope and the configured limit.
func (p *Provider) RecordRateLimitBreach(ctx context.Context, scope string, limitPerMinute int) {
	if p == nil || p.metrics == nil {
		return
	}
	p.metrics.RateLimitBreaches.Add(ctx, 1, metric.WithAttributes(
		Attr("aip.scope", scope), Attr("aip.limit_per_minute", strconv.Itoa(limitPerMinute))))
}

// RecordProofVerification records a proof-token verification
// outcome by token type (DPoP) and result (allow/deny).
func (p *Provider) RecordProofVerification(ctx context.Context, proofType, result string) {
	if p == nil || p.metrics == nil {
		return
	}
	p.metrics.ProofVerifications.Add(ctx, 1, metric.WithAttributes(
		Attr("aip.proof_type", proofType), Attr("aip.result", result)))
}

// RecordExceptionToken records an exception-token mint.
func (p *Provider) RecordExceptionToken(ctx context.Context, result string) {
	if p == nil || p.metrics == nil {
		return
	}
	p.metrics.ExceptionTokens.Add(ctx, 1, metric.WithAttributes(Attr("aip.result", result)))
}

// RecordRevocationLatency records one SSF/CAEP propagation latency
// measurement (v0.4d). eventType is the CAEP event type; dur is
// received - issued.
func (p *Provider) RecordRevocationLatency(ctx context.Context, eventType string, dur time.Duration) {
	if p == nil || p.metrics == nil {
		return
	}
	p.metrics.RevocationLatency.Record(ctx, float64(dur.Milliseconds()),
		metric.WithAttributes(Attr("aip.event_type", eventType)))
}

// RecordSignalTransmitted records one signal transmission outcome.
func (p *Provider) RecordSignalTransmitted(ctx context.Context, eventType, result string) {
	if p == nil || p.metrics == nil {
		return
	}
	p.metrics.SignalsTransmitted.Add(ctx, 1, metric.WithAttributes(Attr("aip.event_type", eventType), Attr("aip.result", result)))
}
