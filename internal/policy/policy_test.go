package policy

import (
	"testing"

	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
)

func TestEvaluate(t *testing.T) {
	pols := []*store.Policy{{ID: "p", TenantID: "tnt", Name: "p", AllowedTools: []string{"http.fetch"},
		AllowedHosts: []string{"api.github.com"}, HighImpactTools: []string{"email.send"}, MaxCallsPerSession: 2, Enabled: true}}
	if r := Evaluate(pols, Request{AgentID: "a", TenantID: "tnt", Tool: "http.fetch", Destination: "api.github.com"}); r.Decision != Allow {
		t.Fatalf("expected allow, got %v", r)
	}
	if r := Evaluate(pols, Request{AgentID: "a", TenantID: "tnt", Tool: "email.send", Destination: "api.github.com"}); r.Decision != StepUp {
		t.Fatalf("expected step_up, got %v", r)
	}
	if r := Evaluate(pols, Request{AgentID: "a", TenantID: "tnt", Tool: "http.fetch", Destination: "evil.example"}); r.Decision != Deny {
		t.Fatalf("expected deny for bad host, got %v", r)
	}
	if r := Evaluate(pols, Request{AgentID: "a", TenantID: "tnt", Tool: "http.fetch", Destination: "api.github.com", CallCount: 2}); r.Decision != Deny {
		t.Fatalf("expected deny at call budget, got %v", r)
	}
	if r := Evaluate(nil, Request{AgentID: "a", TenantID: "tnt", Tool: "http.fetch"}); r.Decision != Deny {
		t.Fatalf("no policy must fail closed, got %v", r)
	}
}
