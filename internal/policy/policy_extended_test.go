package policy

import (
	"testing"

	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
)

func pol() *store.Policy {
	return &store.Policy{ID: "p", TenantID: "tnt", Name: "p",
		AllowedTools:       []string{"http.fetch", "repo.read"},
		AllowedHosts:       []string{"api.github.com"},
		DeniedTools:        []string{"shell.exec"},
		HighImpactTools:    []string{"email.send", "money.spend", "repo.delete"},
		MaxCallsPerSession: 3, Enabled: true}
}

func TestEvaluateTable(t *testing.T) {
	cases := []struct {
		name string
		req  Request
		want Decision
	}{
		{"allow http.fetch", Request{AgentID: "a", TenantID: "tnt", Tool: "http.fetch", Destination: "api.github.com"}, Allow},
		{"allow subdomain host", Request{AgentID: "a", TenantID: "tnt", Tool: "http.fetch", Destination: "sub.api.github.com"}, Allow},
		{"deny unknown tool", Request{AgentID: "a", TenantID: "tnt", Tool: "db.drop", Destination: "api.github.com"}, Deny},
		{"deny denied tool even if allowed", Request{AgentID: "a", TenantID: "tnt", Tool: "shell.exec", Destination: "api.github.com"}, Deny},
		{"deny bad host", Request{AgentID: "a", TenantID: "tnt", Tool: "http.fetch", Destination: "evil.example"}, Deny},
		{"deny host suffix trick", Request{AgentID: "a", TenantID: "tnt", Tool: "http.fetch", Destination: "api.github.com.evil.example"}, Deny},
		{"step-up email.send", Request{AgentID: "a", TenantID: "tnt", Tool: "email.send", Destination: "api.github.com"}, StepUp},
		{"step-up money.spend", Request{AgentID: "a", TenantID: "tnt", Tool: "money.spend", Destination: "api.github.com"}, StepUp},
		{"step-up repo.delete", Request{AgentID: "a", TenantID: "tnt", Tool: "repo.delete", Destination: "api.github.com"}, StepUp},
		{"deny at budget", Request{AgentID: "a", TenantID: "tnt", Tool: "http.fetch", Destination: "api.github.com", CallCount: 3}, Deny},
		{"allow just under budget", Request{AgentID: "a", TenantID: "tnt", Tool: "http.fetch", Destination: "api.github.com", CallCount: 2}, Allow},
		{"deny wrong tenant", Request{AgentID: "a", TenantID: "other", Tool: "http.fetch", Destination: "api.github.com"}, Deny},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if r := Evaluate([]*store.Policy{pol()}, tc.req); r.Decision != tc.want {
				t.Fatalf("want %s, got %s (%s)", tc.want, r.Decision, r.Reason)
			}
		})
	}
}

func TestEvaluateFailClosed(t *testing.T) {
	// No policies at all.
	if r := Evaluate(nil, Request{AgentID: "a", TenantID: "tnt", Tool: "http.fetch"}); r.Decision != Deny {
		t.Fatalf("nil policies must deny, got %v", r)
	}
	// Disabled policy does not apply.
	p := pol()
	p.Enabled = false
	if r := Evaluate([]*store.Policy{p}, Request{AgentID: "a", TenantID: "tnt", Tool: "http.fetch", Destination: "api.github.com"}); r.Decision != Deny {
		t.Fatalf("disabled policy must not allow, got %v", r)
	}
	// Policy for a different agent does not apply.
	p2 := pol()
	p2.AgentID = "other-agent"
	if r := Evaluate([]*store.Policy{p2}, Request{AgentID: "a", TenantID: "tnt", Tool: "http.fetch", Destination: "api.github.com"}); r.Decision != Deny {
		t.Fatalf("agent-scoped policy must not allow other agents, got %v", r)
	}
	// Empty allow-list + empty host list: tool is not restricted by
	// those dimensions, but a policy must still exist.
	p3 := &store.Policy{ID: "p3", TenantID: "tnt", Name: "open", Enabled: true}
	if r := Evaluate([]*store.Policy{p3}, Request{AgentID: "a", TenantID: "tnt", Tool: "anything", Destination: "anywhere.example"}); r.Decision != Allow {
		t.Fatalf("open policy should allow, got %v", r)
	}
}

func TestEvaluateDenyBeatsStepUp(t *testing.T) {
	// A tool that is both denied and high-impact must be denied, not
	// merely stepped up.
	p := pol()
	p.DeniedTools = []string{"email.send"}
	r := Evaluate([]*store.Policy{p}, Request{AgentID: "a", TenantID: "tnt", Tool: "email.send", Destination: "api.github.com"})
	if r.Decision != Deny {
		t.Fatalf("denied tool must beat step-up, got %v", r)
	}
}

func TestEvaluateCrossPolicyOrderIndependent(t *testing.T) {
	// Conjunctive evaluation must not depend on policy list order:
	// the demo policy steps email.send up, the harness policy's
	// allow-list (http.fetch only) denies it. Either order must
	// deny. (The pstack harness saw both outcomes for the same
	// call across runs before this fix.)
	demo := &store.Policy{ID: "demo", TenantID: "tnt", Name: "demo-policy",
		AllowedTools: []string{"http.fetch"}, AllowedHosts: []string{"api.github.com", "httpbin.org"},
		HighImpactTools: []string{"email.send"}, MaxCallsPerSession: 100, Enabled: true}
	harness := &store.Policy{ID: "harness", TenantID: "tnt", Name: "verify-local",
		AllowedTools: []string{"http.fetch"}, AllowedHosts: []string{"127.0.0.1", "httpbin.org", "api.github.com"},
		MaxCallsPerSession: 100, Enabled: true}
	req := Request{AgentID: "a", TenantID: "tnt", Tool: "email.send", Destination: "httpbin.org"}
	for _, order := range [][]*store.Policy{{demo, harness}, {harness, demo}} {
		if r := Evaluate(order, req); r.Decision != Deny {
			t.Fatalf("cross-policy email.send must deny in either order, got %v", r)
		}
	}
	// And a single demo policy on its own still steps the tool up.
	if r := Evaluate([]*store.Policy{demo}, req); r.Decision != StepUp {
		t.Fatalf("demo policy alone must step email.send up, got %v", r)
	}
}

func TestEvaluateReasonIsNonEmpty(t *testing.T) {
	for _, req := range []Request{
		{AgentID: "a", TenantID: "tnt", Tool: "http.fetch", Destination: "api.github.com"},
		{AgentID: "a", TenantID: "tnt", Tool: "nope", Destination: "api.github.com"},
	} {
		if r := Evaluate([]*store.Policy{pol()}, req); r.Reason == "" {
			t.Fatal("every decision must carry a reason for the audit log")
		}
	}
}

func TestActionClass(t *testing.T) {
	cases := []struct {
		tool     string
		class    string
		critical bool
	}{
		{"repo.delete", "delete", true},
		{"share.create", "delete", true},
		{"export.bulk", "delete", true},
		{"security.settings.change", "delete", true},
		{"email.send", "send", false},
		{"money.spend", "send", false},
		{"repo.merge", "send", false},
		{"file.write", "write", false},
		{"http.fetch", "high_impact", false},
	}
	for _, c := range cases {
		class, critical := ActionClass(c.tool)
		if class != c.class || critical != c.critical {
			t.Fatalf("ActionClass(%q) = (%q,%v), want (%q,%v)", c.tool, class, critical, c.class, c.critical)
		}
	}
}

func TestSecondApproverRequired(t *testing.T) {
	if SecondApproverRequired(nil, false) {
		t.Fatal("non-critical actions never need a second approver")
	}
	if !SecondApproverRequired(nil, true) {
		t.Fatal("critical actions need a second approver by default")
	}
	optOut := []*store.Policy{{ID: "p", TenantID: "tnt", SingleApproverCritical: true}}
	if SecondApproverRequired(optOut, true) {
		t.Fatal("a policy with SingleApproverCritical must opt out of the second approver")
	}
}
