// CedarFullPDP (v1.5) is the full Cedar engine as a PDP option, built
// on the free open-source cedar-policy/cedar-go library (Apache-2.0).
// Unlike the "cedar" subset PDP (pdp.go), this parses real Cedar
// language policies — permit/forbid, `when`/`unless` conditions,
// entity attributes, and context — with the Cedar authorizer itself
// deciding. Nothing is re-implemented by hand.
//
// Request mapping (documented in docs/pdp.md):
//   - principal: Agent::"<agentID>", attributes tenant, team, session
//   - action:    Action::"<tool>", attribute name
//   - resource:  Resource::"<destination>" (or Resource::"none"),
//     attribute host
//   - context:   {callCount, callsToday, tenantCallsToday, grant}
//
// Cedar itself has no step-up concept, so the platform layers its
// own rules on top of the Cedar decision, exactly as the built-in
// engine does:
//  1. stored-policy applicability (enabled, tenant, team, agent),
//     daily quotas, and stored denied-tools are checked first —
//     Cedar never widens a stored policy;
//  2. a Cedar Deny is a Deny (fail closed, with the diagnostic);
//  3. a Cedar Allow for a tool the stored policies list as
//     high-impact becomes StepUp (human approval) instead of Allow.
//
// So a Cedar policy set that mirrors a stored policy (permit the
// allowed tool/host, forbid the denied ones) gives the same
// allow/deny/step-up decisions as the built-in engine — proven by
// TestCedarFullParity.
package policy

import (
	"fmt"
	"strings"

	cedar "github.com/cedar-policy/cedar-go"

	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
)

// CedarFullPDP evaluates real Cedar language policies with the
// cedar-go authorizer.
type CedarFullPDP struct {
	Policies *cedar.PolicySet
}

func (c *CedarFullPDP) Name() string { return "cedar-full" }

// LoadCedarFullPolicies parses a Cedar language policy document
// (a .cedar file, not the JSON subset). Any parse error is returned
// — a malformed policy is a startup fatal, never silently ignored.
func LoadCedarFullPolicies(data []byte) (*CedarFullPDP, error) {
	set, err := cedar.NewPolicySetFromBytes("policies.cedar", data)
	if err != nil {
		return nil, fmt.Errorf("cedar-full policies: %w", err)
	}
	if len(set.Map()) == 0 {
		return nil, fmt.Errorf("cedar-full policies: no policies in document")
	}
	return &CedarFullPDP{Policies: set}, nil
}

// applicablePolicies is the stored-policy applicability filter
// shared with the built-in engine: enabled, matching tenant, team
// (when the policy is team-scoped), and agent (when set).
func applicablePolicies(policies []*store.Policy, req Request) []*store.Policy {
	var out []*store.Policy
	for _, p := range policies {
		if p == nil || !p.Enabled {
			continue
		}
		if p.TenantID != "" && p.TenantID != req.TenantID {
			continue
		}
		if p.TeamID != "" && p.TeamID != req.TeamID {
			continue
		}
		if p.AgentID != "" && p.AgentID != req.AgentID {
			continue
		}
		out = append(out, p)
	}
	return out
}

func (c *CedarFullPDP) Evaluate(policies []*store.Policy, req Request) Result {
	applicable := applicablePolicies(policies, req)
	if len(applicable) == 0 {
		return Result{Deny, "no policy applies to this agent/tenant (fail closed)"}
	}
	if name, exceeded := CheckQuota(applicable, req.TenantID, req.TeamID, req.CallsToday, req.TenantCallsToday); exceeded {
		return Result{Deny, "daily call quota exhausted for policy " + name}
	}
	for _, p := range applicable {
		for _, d := range p.DeniedTools {
			if d == req.Tool {
				return Result{Deny, "tool denied by policy " + p.Name}
			}
		}
	}

	// Build the Cedar request. Entity IDs are programmatic
	// (NewEntityUID), so agent/tool/host strings need not be valid
	// Cedar identifiers — policies refer to them quoted, e.g.
	// Action::"http.fetch".
	principal := cedar.NewEntityUID("Agent", cedar.String(req.AgentID))
	action := cedar.NewEntityUID("Action", cedar.String(req.Tool))
	resourceID := req.Destination
	if resourceID == "" {
		resourceID = "none"
	}
	resource := cedar.NewEntityUID("Resource", cedar.String(resourceID))
	entities := cedar.EntityMap{
		principal: {
			UID: principal,
			Attributes: cedar.NewRecord(cedar.RecordMap{
				"tenant":  cedar.String(req.TenantID),
				"team":    cedar.String(req.TeamID),
				"session": cedar.String(req.SessionID),
			}),
		},
		action: {
			UID:        action,
			Attributes: cedar.NewRecord(cedar.RecordMap{"name": cedar.String(req.Tool)}),
		},
		resource: {
			UID:        resource,
			Attributes: cedar.NewRecord(cedar.RecordMap{"host": cedar.String(req.Destination)}),
		},
	}
	cedarReq := cedar.Request{
		Principal: principal,
		Action:    action,
		Resource:  resource,
		Context: cedar.NewRecord(cedar.RecordMap{
			"callCount":        cedar.Long(req.CallCount),
			"callsToday":       cedar.Long(req.CallsToday),
			"tenantCallsToday": cedar.Long(req.TenantCallsToday),
			"grant":            cedar.String(req.GrantID),
		}),
	}
	decision, diag := cedar.Authorize(c.Policies, entities, cedarReq)
	if len(diag.Errors) > 0 {
		// An authorizer error is a fail-closed Deny, never an Allow.
		var msgs []string
		for _, e := range diag.Errors {
			msgs = append(msgs, e.String())
		}
		return Result{Deny, "cedar authorizer error: " + strings.Join(msgs, "; ")}
	}
	if !bool(decision) {
		var reasons []string
		for _, r := range diag.Reasons {
			reasons = append(reasons, fmt.Sprintf("policy %s", r.PolicyID))
		}
		if len(reasons) == 0 {
			reasons = append(reasons, "no cedar policy permits this call (fail closed)")
		}
		return Result{Deny, "denied by cedar: " + strings.Join(reasons, "; ")}
	}
	// Cedar allows: high-impact tools still step up.
	for _, p := range applicable {
		for _, h := range p.HighImpactTools {
			if h == req.Tool {
				return Result{StepUp, "high-impact tool requires human approval"}
			}
		}
	}
	return Result{Allow, "permitted by cedar policy"}
}
