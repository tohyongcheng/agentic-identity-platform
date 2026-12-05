package policy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
)

func pdpReq() Request {
	return Request{AgentID: "agt", SessionID: "ses", TenantID: "tnt", GrantID: "grt", Tool: "http.fetch", Destination: "api.github.com", CallCount: 0}
}

func TestBuiltinPDP(t *testing.T) {
	pdp := BuiltinPDP{}
	pols := []*store.Policy{{ID: "p", TenantID: "tnt", Name: "p", AllowedTools: []string{"http.fetch"}, AllowedHosts: []string{"api.github.com"}, Enabled: true}}
	if r := pdp.Evaluate(pols, pdpReq()); r.Decision != Allow {
		t.Fatalf("builtin PDP must allow, got %+v", r)
	}
	if r := pdp.Evaluate(pols, Request{AgentID: "agt", TenantID: "tnt", Tool: "email.send", Destination: "api.github.com"}); r.Decision != Deny {
		t.Fatalf("builtin PDP must deny unlisted tool, got %+v", r)
	}
}

// fakeOPA is a test OPA server: it answers from a fixed decision.
func fakeOPA(t *testing.T, status int, body string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		if in["input"] == nil {
			t.Error("OPA must receive an input document")
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
}

func TestOPAPDP(t *testing.T) {
	// Object decision.
	srv := fakeOPA(t, 200, `{"result":{"decision":"allow","reason":"opa says yes"}}`)
	defer srv.Close()
	pdp := &OPAPDP{URL: srv.URL, Client: srv.Client()}
	if r := pdp.Evaluate(nil, pdpReq()); r.Decision != Allow || r.Reason != "opa says yes" {
		t.Fatalf("OPA allow must pass through, got %+v", r)
	}
	// Bare boolean decision.
	srv2 := fakeOPA(t, 200, `{"result":false}`)
	defer srv2.Close()
	pdp2 := &OPAPDP{URL: srv2.URL, Client: srv2.Client()}
	if r := pdp2.Evaluate(nil, pdpReq()); r.Decision != Deny {
		t.Fatalf("OPA false must deny, got %+v", r)
	}
	// Step-up decision.
	srv3 := fakeOPA(t, 200, `{"result":{"decision":"step_up","reason":"human approval"}}`)
	defer srv3.Close()
	pdp3 := &OPAPDP{URL: srv3.URL, Client: srv3.Client()}
	if r := pdp3.Evaluate(nil, pdpReq()); r.Decision != StepUp {
		t.Fatalf("OPA step_up must pass through, got %+v", r)
	}
	// Non-200: fail closed.
	srv4 := fakeOPA(t, 500, `{"error":"boom"}`)
	defer srv4.Close()
	pdp4 := &OPAPDP{URL: srv4.URL, Client: srv4.Client()}
	if r := pdp4.Evaluate(nil, pdpReq()); r.Decision != Deny {
		t.Fatalf("OPA 500 must fail closed, got %+v", r)
	}
	// Unreachable: fail closed.
	pdp5 := &OPAPDP{URL: "http://127.0.0.1:1/v1/data/aip/decision"}
	if r := pdp5.Evaluate(nil, pdpReq()); r.Decision != Deny {
		t.Fatalf("unreachable OPA must fail closed, got %+v", r)
	}
	// Garbage response: fail closed.
	srv6 := fakeOPA(t, 200, `not json`)
	defer srv6.Close()
	pdp6 := &OPAPDP{URL: srv6.URL, Client: srv6.Client()}
	if r := pdp6.Evaluate(nil, pdpReq()); r.Decision != Deny {
		t.Fatalf("unparseable OPA response must fail closed, got %+v", r)
	}
	// No URL: fail closed.
	if r := (&OPAPDP{}).Evaluate(nil, pdpReq()); r.Decision != Deny {
		t.Fatalf("OPA without URL must fail closed, got %+v", r)
	}
}

func TestCedarPDP(t *testing.T) {
	pdp, err := LoadCedarPolicies([]byte(`[
		{"effect":"permit","principal":"agt","action":"http.fetch","resource":"api.github.com","conditions":{"max_calls":2}},
		{"effect":"forbid","principal":"*","action":"email.send","resource":"*"}
	]`))
	if err != nil {
		t.Fatal(err)
	}
	if r := pdp.Evaluate(nil, pdpReq()); r.Decision != Allow {
		t.Fatalf("cedar permit must allow, got %+v", r)
	}
	// Forbid wins over permit.
	if r := pdp.Evaluate(nil, Request{AgentID: "agt", Tool: "email.send", Destination: "api.github.com"}); r.Decision != Deny {
		t.Fatalf("cedar forbid must win, got %+v", r)
	}
	// max_calls condition.
	if r := pdp.Evaluate(nil, Request{AgentID: "agt", Tool: "http.fetch", Destination: "api.github.com", CallCount: 2}); r.Decision != Deny {
		t.Fatalf("cedar max_calls must deny at budget, got %+v", r)
	}
	// Default deny.
	if r := pdp.Evaluate(nil, Request{AgentID: "other", Tool: "http.fetch", Destination: "api.github.com"}); r.Decision != Deny {
		t.Fatalf("cedar must default-deny, got %+v", r)
	}
	// Invalid policies are rejected at load, not silently ignored.
	if _, err := LoadCedarPolicies([]byte(`[{"effect":"maybe","principal":"*","action":"*","resource":"*"}]`)); err == nil {
		t.Fatal("unknown cedar effect must be rejected")
	}
	if _, err := LoadCedarPolicies([]byte(`[{"effect":"permit","principal":"*","action":"*","resource":"*","conditions":{"ip":"1.2.3.4"}}]`)); err == nil {
		t.Fatal("unsupported cedar condition must be rejected")
	}
	if _, err := LoadCedarPolicies([]byte(`not json`)); err == nil {
		t.Fatal("invalid cedar JSON must be rejected")
	}
}

func TestPDPFor(t *testing.T) {
	if _, err := PDPFor("", "", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := PDPFor("builtin", "", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := PDPFor("opa", "", nil); err == nil {
		t.Fatal("opa without URL must error")
	}
	if _, err := PDPFor("opa", "http://localhost:8181/v1/data/aip/decision", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := PDPFor("cedar", "", nil); err == nil {
		t.Fatal("cedar without policies must error")
	}
	if _, err := PDPFor("mystery", "", nil); err == nil {
		t.Fatal("unknown PDP must error, not silently fall back")
	}
}
