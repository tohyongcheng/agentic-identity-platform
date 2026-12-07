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
	TeamID      string // v1.0: the agent's team; team policies apply only to their team
	GrantID     string
	Tool        string
	Destination string // host, e.g. api.github.com
	CallCount   int    // calls already made in this session
	// CallsToday / TenantCallsToday are the daily call counts the
	// broker measured for the agent's team / tenant (v1.0 team
	// quotas). A policy's MaxCallsPerDay is checked against the
	// count for its own scope: team policies against CallsToday,
	// tenant policies against TenantCallsToday.
	CallsToday       int
	TenantCallsToday int
}

type Result struct {
	Decision Decision `json:"decision"`
	Reason   string   `json:"reason"`
}

// Action classes (spec §7, v0.4a). A high-impact tool is classified
// by what it does, and the class decides the approval bar:
//   - "delete": delete, grant access to others, change security
//     settings, export in bulk — step-up + second approver (or deny).
//   - "send": send (email/message/post), spend money, merge, publish
//     — step-up, one approver.
//   - "write": write / modify / create shares / open pull requests
//     to external or shared destinations — step-up, one approver.
//   - "high_impact": any other tool the policy lists as high-impact.
func ActionClass(tool string) (class string, critical bool) {
	t := strings.ToLower(tool)
	for _, kw := range []string{"delete", "destroy", "export", "grant", "share", "revoke", "security", "admin", "bulk"} {
		if strings.Contains(t, kw) {
			return "delete", true
		}
	}
	for _, kw := range []string{"send", "spend", "merge", "publish", "post", "transfer", "pay"} {
		if strings.Contains(t, kw) {
			return "send", false
		}
	}
	for _, kw := range []string{"write", "create", "update", "modify", "edit"} {
		if strings.Contains(t, kw) {
			return "write", false
		}
	}
	return "high_impact", false
}

// SecondApproverRequired reports whether a critical-class action
// needs two distinct approvers under the applicable policies.
// Default is true for critical actions; a policy may opt out for
// its scope with SingleApproverCritical (spec §7, docs/approvals.md).
func SecondApproverRequired(policies []*store.Policy, critical bool) bool {
	if !critical {
		return false
	}
	for _, p := range policies {
		if p != nil && p.SingleApproverCritical {
			return false
		}
	}
	return true
}

// CheckQuota reports whether any enabled, applicable policy's
// daily call cap is already reached. It returns the first exceeded
// policy's name. Team policies are checked against the team's daily
// count, tenant policies against the tenant's daily count (v1.0).
// QuotaCaps returns the effective daily caps for a call: the most
// restrictive (smallest positive) MaxCallsPerDay among applicable
// team policies, and among applicable tenant policies. 0 means
// unlimited for that scope. The broker reserves against both caps
// atomically (store.QuotaReserve), so a team cap can only narrow
// the tenant cap, never widen it.
func QuotaCaps(policies []*store.Policy, tenantID, teamID string) (teamCap, tenantCap int) {
	for _, p := range policies {
		if !p.Enabled || p.MaxCallsPerDay <= 0 {
			continue
		}
		if p.TenantID != "" && p.TenantID != tenantID {
			continue
		}
		if p.TeamID != "" {
			if p.TeamID != teamID {
				continue
			}
			if teamCap == 0 || p.MaxCallsPerDay < teamCap {
				teamCap = p.MaxCallsPerDay
			}
		} else {
			if tenantCap == 0 || p.MaxCallsPerDay < tenantCap {
				tenantCap = p.MaxCallsPerDay
			}
		}
	}
	return teamCap, tenantCap
}

func CheckQuota(policies []*store.Policy, tenantID, teamID string, teamCalls, tenantCalls int) (string, bool) {
	for _, p := range policies {
		if !p.Enabled || p.MaxCallsPerDay <= 0 {
			continue
		}
		if p.TenantID != "" && p.TenantID != tenantID {
			continue
		}
		if p.TeamID != "" && p.TeamID != teamID {
			continue
		}
		count := tenantCalls
		if p.TeamID != "" {
			count = teamCalls
		}
		if count >= p.MaxCallsPerDay {
			return p.Name, true
		}
	}
	return "", false
}

// Evaluate returns allow/deny/step_up for one call.
func Evaluate(policies []*store.Policy, req Request) Result {
	applicable := applicablePolicies(policies, req)
	if len(applicable) == 0 {
		return Result{Deny, "no policy applies to this agent/tenant (fail closed)"}
	}
	// v1.0 team quota: checked against the count for the policy's
	// own scope. Because evaluation is conjunctive (every applicable
	// policy must allow), a team quota can only narrow the tenant
	// policy, never widen it.
	if name, exceeded := CheckQuota(applicable, req.TenantID, req.TeamID, req.CallsToday, req.TenantCallsToday); exceeded {
		return Result{Deny, "daily call quota exhausted for policy " + name}
	}
	// Per-policy decision first, then combine across policies with a
	// fixed precedence: Deny > StepUp > Allow. Within one policy the
	// order is denied-tools / session budget, then high-impact
	// step-up, then allow-list / host checks — so a tool the policy
	// lists as high-impact steps up even though it is not in that
	// policy's allow-list (the demo policy relies on this: its
	// allow-list is only http.fetch, yet email.send must step up).
	// Across policies, a deny in any policy beats a step-up in
	// another, so the outcome no longer depends on which policy
	// ListPolicies returns first. Previously the single loop
	// returned on the first policy's decision, so whether a call
	// stepped up or was denied depended on list order — the pstack
	// harness saw both outcomes for the same email.send call
	// across runs.
	stepUp := false
	for _, p := range applicable {
		policyStepUp := false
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
				policyStepUp = true
			}
		}
		if len(p.AllowedTools) > 0 {
			ok := false
			for _, t := range p.AllowedTools {
				if t == req.Tool || t == "*" {
					ok = true
				}
			}
			// A tool this policy lists as high-impact steps up even
			// though it is not in this policy's allow-list; a tool
			// another policy steps up does not excuse this policy's
			// allow-list deny.
			if !ok && !policyStepUp {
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
		if policyStepUp {
			stepUp = true
		}
	}
	if stepUp {
		return Result{StepUp, "high-impact tool requires human approval"}
	}
	return Result{Allow, "allowed by policy"}
}
