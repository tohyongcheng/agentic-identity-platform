// Package policy is the Policy Decision Point (PDP): per-call decisions
// with session history. AuthZEN-compatible decision shape so the PDP can
// be swapped for OPA/Cedar later without rewriting enforcement points.
package policy

import (
	"strings"

	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
)

type Decision string

const (
	Allow  Decision = "allow"
	Deny   Decision = "deny"
	StepUp Decision = "step_up" // human approval required
)

type Request struct {
	AgentID     string
	SessionID   string
	TenantID    string
	GrantID     string
	Tool        string
	Destination string // host, e.g. api.github.com
	CallCount   int    // calls already made in this session
}

type Result struct {
	Decision Decision `json:"decision"`
	Reason   string   `json:"reason"`
}

// Evaluate returns allow/deny/step_up for one call.
func Evaluate(policies []*store.Policy, req Request) Result {
	var applicable []*store.Policy
	for _, p := range policies {
		if !p.Enabled {
			continue
		}
		if p.TenantID != "" && p.TenantID != req.TenantID {
			continue
		}
		if p.AgentID != "" && p.AgentID != req.AgentID {
			continue
		}
		applicable = append(applicable, p)
	}
	if len(applicable) == 0 {
		return Result{Deny, "no policy applies to this agent/tenant (fail closed)"}
	}
	for _, p := range applicable {
		for _, d := range p.DeniedTools {
			if d == req.Tool {
				return Result{Deny, "tool denied by policy " + p.Name}
			}
		}
		if p.MaxCallsPerSession > 0 && req.CallCount >= p.MaxCallsPerSession {
			return Result{Deny, "session call budget exhausted"}
		}
		for _, h := range p.HighImpactTools {
			if h == req.Tool {
				return Result{StepUp, "high-impact tool requires human approval"}
			}
		}
		if len(p.AllowedTools) > 0 {
			ok := false
			for _, t := range p.AllowedTools {
				if t == req.Tool || t == "*" {
					ok = true
				}
			}
			if !ok {
				return Result{Deny, "tool not in policy allow-list"}
			}
		}
		if req.Destination != "" && len(p.AllowedHosts) > 0 {
			ok := false
			for _, h := range p.AllowedHosts {
				if h == req.Destination || strings.HasSuffix(req.Destination, "."+h) {
					ok = true
				}
			}
			if !ok {
				return Result{Deny, "destination not in policy allow-list"}
			}
		}
	}
	return Result{Allow, "allowed by policy"}
}
