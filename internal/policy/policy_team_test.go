package policy

import (
	"testing"

	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
)

func TestTeamPolicyAppliesOnlyToItsTeam(t *testing.T) {
	tenant := &store.Policy{ID: "p1", TenantID: "tnt", Name: "tenant", AllowedTools: []string{"http.fetch"}, AllowedHosts: []string{"api.github.com"}, Enabled: true}
	team := &store.Policy{ID: "p2", TenantID: "tnt", TeamID: "team-a", Name: "team-a", DeniedTools: []string{"http.fetch"}, Enabled: true}
	policies := []*store.Policy{tenant, team}

	// Agent in team-a: the team policy denies the tool.
	if r := Evaluate(policies, Request{TenantID: "tnt", TeamID: "team-a", Tool: "http.fetch", Destination: "api.github.com"}); r.Decision != Deny {
		t.Fatalf("team-a call: got %v, want deny", r.Decision)
	}
	// Agent in team-b: the team-a policy does not apply.
	if r := Evaluate(policies, Request{TenantID: "tnt", TeamID: "team-b", Tool: "http.fetch", Destination: "api.github.com"}); r.Decision != Allow {
		t.Fatalf("team-b call: got %v, want allow", r.Decision)
	}
	// No team on the request: team policy does not apply.
	if r := Evaluate(policies, Request{TenantID: "tnt", Tool: "http.fetch", Destination: "api.github.com"}); r.Decision != Allow {
		t.Fatalf("no-team call: got %v, want allow", r.Decision)
	}
}

func TestTeamPolicyCanOnlyNarrow(t *testing.T) {
	// Tenant policy denies tool X; a permissive team policy cannot
	// re-allow it — evaluation is conjunctive.
	tenant := &store.Policy{ID: "p1", TenantID: "tnt", Name: "tenant", DeniedTools: []string{"db.drop"}, AllowedTools: []string{"*"}, Enabled: true}
	team := &store.Policy{ID: "p2", TenantID: "tnt", TeamID: "team-a", Name: "team-a", AllowedTools: []string{"*"}, Enabled: true}
	if r := Evaluate([]*store.Policy{tenant, team}, Request{TenantID: "tnt", TeamID: "team-a", Tool: "db.drop"}); r.Decision != Deny {
		t.Fatalf("team policy widened a tenant denial: got %v", r.Decision)
	}
}

func TestTeamQuota(t *testing.T) {
	tenant := &store.Policy{ID: "p0", TenantID: "tnt", Name: "tenant", AllowedTools: []string{"http.fetch"}, Enabled: true}
	team := &store.Policy{ID: "p1", TenantID: "tnt", TeamID: "team-a", Name: "team-a", AllowedTools: []string{"http.fetch"}, MaxCallsPerDay: 2, Enabled: true}
	policies := []*store.Policy{tenant, team}
	// 1 call today: allowed.
	if r := Evaluate(policies, Request{TenantID: "tnt", TeamID: "team-a", Tool: "http.fetch", CallsToday: 1}); r.Decision != Allow {
		t.Fatalf("1/2 calls: got %v, want allow", r.Decision)
	}
	// 2 calls today: cap reached, denied.
	if r := Evaluate(policies, Request{TenantID: "tnt", TeamID: "team-a", Tool: "http.fetch", CallsToday: 2}); r.Decision != Deny {
		t.Fatalf("2/2 calls: got %v, want deny", r.Decision)
	}
	// Same cap, different team: the team-a policy does not apply to
	// team-b, so only the tenant policy governs it.
	if r := Evaluate(policies, Request{TenantID: "tnt", TeamID: "team-b", Tool: "http.fetch", CallsToday: 2}); r.Decision != Allow {
		t.Fatalf("other team at cap: got %v, want allow", r.Decision)
	}
}

func TestTenantQuotaUsesTenantCount(t *testing.T) {
	tenant := &store.Policy{ID: "p1", TenantID: "tnt", Name: "tenant", AllowedTools: []string{"http.fetch"}, MaxCallsPerDay: 3, Enabled: true}
	// Team count is high but tenant count is low: allowed.
	if r := Evaluate([]*store.Policy{tenant}, Request{TenantID: "tnt", TeamID: "team-a", Tool: "http.fetch", CallsToday: 99, TenantCallsToday: 2}); r.Decision != Allow {
		t.Fatalf("tenant under cap: got %v, want allow", r.Decision)
	}
	// Tenant count at cap: denied even though this team is quiet.
	if r := Evaluate([]*store.Policy{tenant}, Request{TenantID: "tnt", TeamID: "team-a", Tool: "http.fetch", CallsToday: 0, TenantCallsToday: 3}); r.Decision != Deny {
		t.Fatalf("tenant at cap: got %v, want deny", r.Decision)
	}
}

func TestCheckQuota(t *testing.T) {
	policies := []*store.Policy{
		{ID: "p1", TenantID: "tnt", TeamID: "team-a", Name: "team-a", MaxCallsPerDay: 1, Enabled: true},
		{ID: "p2", TenantID: "tnt", Name: "tenant", MaxCallsPerDay: 10, Enabled: true},
	}
	if name, ok := CheckQuota(policies, "tnt", "team-a", 1, 0); !ok || name != "team-a" {
		t.Fatalf("CheckQuota team: %q %v", name, ok)
	}
	if _, ok := CheckQuota(policies, "tnt", "team-b", 1, 0); ok {
		t.Fatal("CheckQuota applied a team policy to another team")
	}
	if name, ok := CheckQuota(policies, "tnt", "team-b", 0, 10); !ok || name != "tenant" {
		t.Fatalf("CheckQuota tenant: %q %v", name, ok)
	}
	// Disabled policy never caps.
	policies[0].Enabled = false
	if _, ok := CheckQuota(policies, "tnt", "team-a", 5, 0); ok {
		t.Fatal("disabled policy capped calls")
	}
}
