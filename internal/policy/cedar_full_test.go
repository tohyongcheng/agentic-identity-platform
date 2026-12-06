package policy

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
)

// TestCedarFullExamplePolicies loads the shipped example document
// and proves it permits the demo fetch and steps up the send.
func TestCedarFullExamplePolicies(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	dir := filepath.Dir(file)
	var doc []byte
	var err error
	for {
		doc, err = os.ReadFile(filepath.Join(dir, "examples", "cedar", "policies.cedar"))
		if err == nil {
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("example policies.cedar not found: %v", err)
		}
		dir = parent
	}
	full, err := LoadCedarFullPolicies(doc)
	if err != nil {
		t.Fatalf("example policies must parse: %v", err)
	}
	pols := []*store.Policy{{ID: "p", TenantID: "tnt", Name: "p", Enabled: true,
		HighImpactTools: []string{"email.send"}}}
	if r := full.Evaluate(pols, Request{AgentID: "a", TenantID: "tnt", Tool: "http.fetch", Destination: "api.github.com"}); r.Decision != Allow {
		t.Fatalf("example must allow fetch, got %+v", r)
	}
	if r := full.Evaluate(pols, Request{AgentID: "a", TenantID: "tnt", Tool: "email.send", Destination: "api.github.com"}); r.Decision != StepUp {
		t.Fatalf("example must step up send, got %+v", r)
	}
	if r := full.Evaluate(pols, Request{AgentID: "a", TenantID: "tnt", Tool: "http.fetch", Destination: "evil.example"}); r.Decision != Deny {
		t.Fatalf("example must deny other hosts, got %+v", r)
	}
}

// parityPols is the stored-policy fixture from TestEvaluate: fetch
// allowed to api.github.com, email.send is high-impact, session
// budget 2.
func parityPols() []*store.Policy {
	return []*store.Policy{{ID: "p", TenantID: "tnt", Name: "p", AllowedTools: []string{"http.fetch"},
		AllowedHosts: []string{"api.github.com"}, HighImpactTools: []string{"email.send"}, MaxCallsPerSession: 2, Enabled: true}}
}

// parityCedar mirrors parityPols in real Cedar language: permit the
// fetch (host + session budget in `when`), permit email.send so the
// platform's step-up layer can classify it, and nothing else.
const parityCedar = `
permit(principal, action == Action::"http.fetch", resource)
  when { resource.host == "api.github.com" && context.callCount < 2 };
permit(principal, action == Action::"email.send", resource)
  when { resource.host == "api.github.com" };
`

func mustCedarFull(t *testing.T, doc string) *CedarFullPDP {
	t.Helper()
	pdp, err := LoadCedarFullPolicies([]byte(doc))
	if err != nil {
		t.Fatalf("load cedar-full policies: %v", err)
	}
	return pdp
}

// TestCedarFullParity runs the same requests through the built-in
// engine and the full Cedar engine and requires identical decisions
// on the core allow/deny/step-up cases.
func TestCedarFullParity(t *testing.T) {
	builtin := BuiltinPDP{}
	full := mustCedarFull(t, parityCedar)
	pols := parityPols()
	cases := []struct {
		name string
		req  Request
		want Decision
	}{
		{"allowed fetch", Request{AgentID: "a", TenantID: "tnt", Tool: "http.fetch", Destination: "api.github.com"}, Allow},
		{"bad host", Request{AgentID: "a", TenantID: "tnt", Tool: "http.fetch", Destination: "evil.example"}, Deny},
		{"high-impact step-up", Request{AgentID: "a", TenantID: "tnt", Tool: "email.send", Destination: "api.github.com"}, StepUp},
		{"session budget exhausted", Request{AgentID: "a", TenantID: "tnt", Tool: "http.fetch", Destination: "api.github.com", CallCount: 2}, Deny},
		{"unlisted tool", Request{AgentID: "a", TenantID: "tnt", Tool: "shell.exec", Destination: "api.github.com"}, Deny},
		{"no applicable policy", Request{AgentID: "a", TenantID: "other", Tool: "http.fetch", Destination: "api.github.com"}, Deny},
	}
	for _, tc := range cases {
		b := builtin.Evaluate(pols, tc.req)
		f := full.Evaluate(pols, tc.req)
		if b.Decision != tc.want {
			t.Fatalf("%s: builtin want %s got %+v", tc.name, tc.want, b)
		}
		if f.Decision != tc.want {
			t.Fatalf("%s: cedar-full want %s got %+v", tc.name, tc.want, f)
		}
	}
}

// TestCedarFullForbidWins proves forbid beats permit in the real
// engine: a forbid on callsToday >= 5 denies even though the permit
// matches.
func TestCedarFullForbidWins(t *testing.T) {
	full := mustCedarFull(t, `
permit(principal, action, resource);
forbid(principal, action, resource) when { context.callsToday >= 5 };
`)
	pols := []*store.Policy{{ID: "p", TenantID: "tnt", Name: "p", Enabled: true}}
	if r := full.Evaluate(pols, Request{AgentID: "a", TenantID: "tnt", Tool: "http.fetch", Destination: "api.github.com", CallsToday: 4}); r.Decision != Allow {
		t.Fatalf("callsToday 4 must allow, got %+v", r)
	}
	if r := full.Evaluate(pols, Request{AgentID: "a", TenantID: "tnt", Tool: "http.fetch", Destination: "api.github.com", CallsToday: 5}); r.Decision != Deny {
		t.Fatalf("callsToday 5 must be forbidden, got %+v", r)
	}
}

// TestCedarFullAttributeCondition proves Cedar conditions on entity
// attributes can narrow beyond the built-in engine: the stored
// policy applies to tenant "other", the built-in engine allows, but
// the Cedar policy only permits tenant "tnt".
func TestCedarFullAttributeCondition(t *testing.T) {
	full := mustCedarFull(t, `
permit(principal, action, resource) when { principal.tenant == "tnt" };
`)
	pols := []*store.Policy{{ID: "p", TenantID: "other", Name: "p", Enabled: true}}
	req := Request{AgentID: "a", TenantID: "other", Tool: "http.fetch", Destination: "api.github.com"}
	if r := (BuiltinPDP{}).Evaluate(pols, req); r.Decision != Allow {
		t.Fatalf("builtin must allow for tenant other, got %+v", r)
	}
	if r := full.Evaluate(pols, req); r.Decision != Deny {
		t.Fatalf("cedar-full must deny when principal.tenant != tnt, got %+v", r)
	}
}

// TestCedarFullLoadErrors: malformed Cedar and an empty document
// are rejected at load time, never silently ignored.
func TestCedarFullLoadErrors(t *testing.T) {
	if _, err := LoadCedarFullPolicies([]byte(`permit(principal, action, resource`)); err == nil {
		t.Fatal("malformed cedar must fail to load")
	}
	if _, err := LoadCedarFullPolicies([]byte("")); err == nil {
		t.Fatal("empty cedar document must fail to load")
	}
	if _, err := LoadCedarFullPolicies([]byte("// only a comment\n")); err == nil {
		t.Fatal("comment-only cedar document must fail to load")
	}
}

// TestCedarFullPDPFor wires the new engine name through PDPFor.
func TestCedarFullPDPFor(t *testing.T) {
	if _, err := PDPFor("cedar-full", "", nil); err == nil {
		t.Fatal("cedar-full without policies must error")
	}
	pdp, err := PDPFor("cedar-full", "", []byte(parityCedar))
	if err != nil {
		t.Fatalf("cedar-full PDPFor: %v", err)
	}
	if pdp.Name() != "cedar-full" {
		t.Fatalf("want name cedar-full, got %q", pdp.Name())
	}
}

// TestCedarFullQuotaAndDeniedTools proves the stored-policy layers
// still apply under cedar-full: a daily quota and a denied tool
// deny even when Cedar permits.
func TestCedarFullQuotaAndDeniedTools(t *testing.T) {
	full := mustCedarFull(t, `permit(principal, action, resource);`)
	pols := []*store.Policy{{ID: "p", TenantID: "tnt", Name: "p", Enabled: true,
		MaxCallsPerDay: 1, DeniedTools: []string{"shell.exec"}}}
	req := Request{AgentID: "a", TenantID: "tnt", Tool: "http.fetch", Destination: "api.github.com", TenantCallsToday: 1}
	if r := full.Evaluate(pols, req); r.Decision != Deny {
		t.Fatalf("quota exhausted must deny under cedar-full, got %+v", r)
	}
	req.TenantCallsToday = 0
	req.Tool = "shell.exec"
	if r := full.Evaluate(pols, req); r.Decision != Deny {
		t.Fatalf("denied tool must deny under cedar-full, got %+v", r)
	}
}
