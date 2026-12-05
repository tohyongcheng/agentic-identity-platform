package policy

import (
	"testing"

	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
)

// TestQuotaCaps: most restrictive positive cap wins per scope; a team
// cap only ever narrows, and policies for other tenants/teams are
// ignored. 0 means unlimited for that scope.
func TestQuotaCaps(t *testing.T) {
	policies := []*store.Policy{
		{ID: "t1", TenantID: "tnt", TeamID: "team-a", Name: "team-a", MaxCallsPerDay: 10, Enabled: true},
		{ID: "t2", TenantID: "tnt", TeamID: "team-a", Name: "team-a-2", MaxCallsPerDay: 5, Enabled: true},
		{ID: "t3", TenantID: "tnt", Name: "tenant", MaxCallsPerDay: 100, Enabled: true},
		{ID: "t4", TenantID: "tnt", Name: "tenant-2", MaxCallsPerDay: 50, Enabled: true},
		{ID: "other-team", TenantID: "tnt", TeamID: "team-b", Name: "team-b", MaxCallsPerDay: 1, Enabled: true},
		{ID: "other-tenant", TenantID: "tnt2", Name: "other", MaxCallsPerDay: 1, Enabled: true},
		{ID: "disabled", TenantID: "tnt", TeamID: "team-a", Name: "off", MaxCallsPerDay: 1, Enabled: false},
		{ID: "uncapped", TenantID: "tnt", Name: "uncapped", MaxCallsPerDay: 0, Enabled: true},
	}
	teamCap, tenantCap := QuotaCaps(policies, "tnt", "team-a")
	if teamCap != 5 || tenantCap != 50 {
		t.Fatalf("caps: team=%d tenant=%d, want 5/50", teamCap, tenantCap)
	}
	// An agent with no team has no team cap, only the tenant cap.
	teamCap, tenantCap = QuotaCaps(policies, "tnt", "")
	if teamCap != 0 || tenantCap != 50 {
		t.Fatalf("no-team caps: team=%d tenant=%d, want 0/50", teamCap, tenantCap)
	}
	// The other tenant sees only its own tenant policy (cap 1);
	// team-a's policies do not apply there.
	teamCap, tenantCap = QuotaCaps(policies, "tnt2", "team-a")
	if teamCap != 0 || tenantCap != 1 {
		t.Fatalf("other-tenant caps: team=%d tenant=%d, want 0/1", teamCap, tenantCap)
	}
}
