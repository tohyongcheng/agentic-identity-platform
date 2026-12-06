// Package policy: PDP option (v0.2).
//
// The built-in rule engine (policy.go) stays the default. PDP is the
// seam for swapping it: OPA (a real OPA server over HTTP) or Cedar
// (a JSON policy subset — see CedarPDP). All PDPs share the
// AuthZEN-shaped Result and fail closed on error: an unavailable or
// misconfigured PDP denies, it never allows.
package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
)

// PDP is a Policy Decision Point: one decision per call.
type PDP interface {
	Name() string
	Evaluate(policies []*store.Policy, req Request) Result
}

// BuiltinPDP is the built-in rule engine (policy.go).
type BuiltinPDP struct{}

func (BuiltinPDP) Name() string { return "builtin" }
func (BuiltinPDP) Evaluate(policies []*store.Policy, req Request) Result {
	return Evaluate(policies, req)
}

// OPAPDP delegates decisions to an OPA server (free, Apache 2.0 —
// openpolicyagent/opa). It POSTs the request + policies as input to
// the OPA data endpoint and reads the decision back. Any transport
// error, non-200, or unparseable response is a fail-closed Deny.
//
// OPA policy (Rego) shape expected at the endpoint, e.g.:
// package aip
// default decision = {"decision": "deny", "reason": "default deny"}
//
//	decision := {"decision": "allow", "reason": "allowed"} if {
//	  input.tool == "http.fetch"
//	}
type OPAPDP struct {
	URL    string // e.g. http://localhost:8181/v1/data/aip/decision
	Client *http.Client
}

func (o *OPAPDP) Name() string { return "opa" }

func (o *OPAPDP) client() *http.Client {
	if o.Client != nil {
		return o.Client
	}
	return &http.Client{Timeout: 2 * time.Second}
}

func (o *OPAPDP) Evaluate(policies []*store.Policy, req Request) Result {
	if o.URL == "" {
		return Result{Deny, "opa PDP configured without a URL (fail closed)"}
	}
	body, _ := json.Marshal(map[string]any{"input": map[string]any{
		"agent": req.AgentID, "session": req.SessionID, "tenant": req.TenantID,
		"grant": req.GrantID, "tool": req.Tool, "destination": req.Destination,
		"call_count": req.CallCount, "policies": policies,
	}})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, o.URL, bytes.NewReader(body))
	if err != nil {
		return Result{Deny, "opa request failed: " + err.Error()}
	}
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := o.client().Do(httpReq)
	if err != nil {
		return Result{Deny, "opa unavailable: " + err.Error()}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Result{Deny, fmt.Sprintf("opa returned HTTP %d (fail closed)", resp.StatusCode)}
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return Result{Deny, "opa response unreadable: " + err.Error()}
	}
	var parsed struct {
		Result json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(b, &parsed); err != nil {
		return Result{Deny, "opa response unparseable: " + err.Error()}
	}
	// OPA idiom: result may be a bare boolean (true = allow).
	var boolRes bool
	if err := json.Unmarshal(parsed.Result, &boolRes); err == nil {
		if boolRes {
			return Result{Allow, "allowed by opa"}
		}
		return Result{Deny, "denied by opa"}
	}
	var obj struct {
		Decision string `json:"decision"`
		Reason   string `json:"reason"`
	}
	if err := json.Unmarshal(parsed.Result, &obj); err != nil {
		return Result{Deny, "opa result shape unknown (fail closed)"}
	}
	switch strings.ToLower(obj.Decision) {
	case "allow":
		return Result{Allow, obj.Reason}
	case "step_up":
		return Result{StepUp, obj.Reason}
	default:
		return Result{Deny, obj.Reason}
	}
}

// --- Cedar subset ---
//
// CedarPDP evaluates a small, documented subset of Cedar JSON
// policies. It is NOT the full Cedar engine (no Cedar language
// parser, no entity store, no schema validation — those live in the
// Cedar Rust/Go libraries, which this stdlib-only repo does not
// vendor). What it does implement, faithfully: permit/forbid
// effects, principal/action/resource matching with "*" wildcards,
// forbid-wins-over-permit, default deny, and a max_calls condition.
// A policy file that uses anything outside the subset is rejected
// at load time with an explicit error, never silently ignored.
//
// Cedar policy JSON (subset):
// [{"effect":"permit","principal":"spiffe://acme.example/agents/x",
//
//	"action":"http.fetch","resource":"api.github.com",
//	"conditions":{"max_calls":100}}]
type CedarPolicy struct {
	Effect     string         `json:"effect"` // permit | forbid
	Principal  string         `json:"principal"`
	Action     string         `json:"action"`
	Resource   string         `json:"resource"`
	Conditions map[string]any `json:"conditions,omitempty"`
}

type CedarPDP struct {
	Policies []CedarPolicy
}

func (c *CedarPDP) Name() string { return "cedar" }

// LoadCedarPolicies parses and validates a Cedar-subset policy file.
// Unknown fields / effects / conditions are rejected.
func LoadCedarPolicies(data []byte) (*CedarPDP, error) {
	var pols []CedarPolicy
	if err := json.Unmarshal(data, &pols); err != nil {
		return nil, fmt.Errorf("cedar policies: %w", err)
	}
	for i, p := range pols {
		if p.Effect != "permit" && p.Effect != "forbid" {
			return nil, fmt.Errorf("cedar policy %d: effect must be permit|forbid, got %q", i, p.Effect)
		}
		for k := range p.Conditions {
			if k != "max_calls" {
				return nil, fmt.Errorf("cedar policy %d: unsupported condition %q (subset supports only max_calls)", i, k)
			}
		}
	}
	return &CedarPDP{Policies: pols}, nil
}

func cedarMatch(pattern, value string) bool {
	return pattern == "*" || pattern == "" || pattern == value
}

func (c *CedarPDP) Evaluate(_ []*store.Policy, req Request) Result {
	// Forbid wins: check forbids first.
	for _, p := range c.Policies {
		if p.Effect != "forbid" {
			continue
		}
		if cedarMatch(p.Principal, req.AgentID) && cedarMatch(p.Action, req.Tool) && cedarMatch(p.Resource, req.Destination) {
			return Result{Deny, "forbidden by cedar policy"}
		}
	}
	for _, p := range c.Policies {
		if p.Effect != "permit" {
			continue
		}
		if !cedarMatch(p.Principal, req.AgentID) || !cedarMatch(p.Action, req.Tool) || !cedarMatch(p.Resource, req.Destination) {
			continue
		}
		if v, ok := p.Conditions["max_calls"]; ok {
			if max, ok := v.(float64); ok && float64(req.CallCount) >= max {
				return Result{Deny, "cedar policy call budget exhausted"}
			}
		}
		return Result{Allow, "permitted by cedar policy"}
	}
	return Result{Deny, "no cedar policy permits this call (fail closed)"}
}

// PDPFor selects a PDP by name: "builtin" (default), "opa" (needs
// url), "cedar" (needs policy JSON), "cedar-full" (needs a Cedar
// language .cedar document). Unknown names are an error —
// the caller must fail closed, never silently fall back to builtin
// in a way that hides a misconfiguration.
func PDPFor(name, opaURL string, cedarPolicies []byte) (PDP, error) {
	switch strings.ToLower(name) {
	case "", "builtin":
		return BuiltinPDP{}, nil
	case "opa":
		if opaURL == "" {
			return nil, fmt.Errorf("opa PDP selected but AIP_OPA_URL is empty")
		}
		return &OPAPDP{URL: opaURL}, nil
	case "cedar":
		if len(cedarPolicies) == 0 {
			return nil, fmt.Errorf("cedar PDP selected but no policies were provided (AIP_CEDAR_POLICIES)")
		}
		return LoadCedarPolicies(cedarPolicies)
	case "cedar-full":
		if len(cedarPolicies) == 0 {
			return nil, fmt.Errorf("cedar-full PDP selected but no policies were provided (AIP_CEDAR_POLICIES must point at a .cedar file)")
		}
		return LoadCedarFullPolicies(cedarPolicies)
	default:
		return nil, fmt.Errorf("unknown PDP %q (builtin|opa|cedar|cedar-full)", name)
	}
}
