package broker

import (
	"strings"
	"testing"

	"github.com/tohyongcheng/agentic-identity-platform/internal/observability"
)

// TestExchangeTraced: an exchange with an in-memory observability
// provider records a broker.exchange span carrying tenant/audience
// attributes — and no token value anywhere in the span.
func TestExchangeTraced(t *testing.T) {
	b, _ := testBroker(t)
	obs, rec, _ := observability.NewInMemoryProvider()
	defer obs.Shutdown(t.Context())
	b.Obs = obs
	res, err := b.Exchange(ExchangeRequest{AgentID: "agt", SessionID: "ses", GrantID: "grt", Audience: "api.github.com", Tool: "http.fetch"})
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if !strings.HasPrefix(res.AccessToken, "demo_at_") {
		t.Fatalf("unexpected token prefix: %q", res.AccessToken)
	}
	spans := rec.Ended()
	if len(spans) != 1 {
		t.Fatalf("expected 1 span, got %d", len(spans))
	}
	sp := spans[0]
	if sp.Name() != "broker.exchange" {
		t.Errorf("span name = %q", sp.Name())
	}
	attrs := map[string]string{}
	for _, a := range sp.Attributes() {
		attrs[string(a.Key)] = a.Value.AsString()
		if strings.Contains(a.Value.AsString(), res.AccessToken) {
			t.Errorf("span leaked the access token in %v", a.Key)
		}
	}
	if attrs["aip.tenant_id"] != "tnt" || attrs["aip.audience"] != "api.github.com" || attrs["aip.agent_id"] != "agt" {
		t.Errorf("span attrs = %v", attrs)
	}
}

// TestRevokeTraced: revoke records a broker.revoke span.
func TestRevokeTraced(t *testing.T) {
	b, _ := testBroker(t)
	obs, rec, _ := observability.NewInMemoryProvider()
	defer obs.Shutdown(t.Context())
	b.Obs = obs
	if _, err := b.Revoke("grant", "grt", "test"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	spans := rec.Ended()
	if len(spans) != 1 || spans[0].Name() != "broker.revoke" {
		t.Fatalf("expected 1 broker.revoke span, got %v", spans)
	}
}
