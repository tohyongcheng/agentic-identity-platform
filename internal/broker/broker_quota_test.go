package broker

import (
	"testing"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
)

// TestTeamDailyQuotaEnforcedByBroker: the broker counts successful
// exchanges per team and denies once the team's policy cap is hit;
// the other team's exchanges keep working.
func TestTeamDailyQuotaEnforcedByBroker(t *testing.T) {
	b, db, _ := fixture(t)
	// Agent agt belongs to team-a; give it a team policy with cap 1.
	db.Agents["agt"].TeamID = "team-a"
	db.Policies["pol-team"] = &store.Policy{ID: "pol-team", TenantID: "tnt", TeamID: "team-a", Name: "team-a",
		AllowedTools: []string{"http.fetch"}, AllowedHosts: []string{"api.github.com"}, MaxCallsPerDay: 1, Enabled: true}
	// Second agent in team-b with its own grant.
	db.Agents["agt-b"] = &store.Agent{ID: "agt-b", TenantID: "tnt", TeamID: "team-b", SPIFFEID: "spiffe://acme.example/agents/b"}
	db.Sessions["ses-b"] = &store.Session{ID: "ses-b", AgentID: "agt-b", TenantID: "tnt", ExpiresAt: time.Now().Add(time.Hour)}
	db.Grants["grt-b"] = &store.Grant{ID: "grt-b", TenantID: "tnt", UserID: "usr", AgentID: "agt-b",
		PermissionSet: "Read GitHub", Permissions: []string{"repo:read"}, Services: []string{"api.github.com"}, ExpiresAt: time.Now().Add(time.Hour)}

	if _, err := exch(b, "grt", "api.github.com"); err != nil {
		t.Fatalf("first exchange: %v", err)
	}
	// Team-a cap is 1: the second exchange for team-a is denied.
	if _, err := exch(b, "grt", "api.github.com"); err == nil {
		t.Fatal("second exchange for team-a succeeded past the daily quota")
	}
	// Team-b has no cap: its exchange still works.
	if _, err := b.Exchange(ExchangeRequest{AgentID: "agt-b", SessionID: "ses-b", GrantID: "grt-b", Audience: "api.github.com", Tool: "http.fetch"}); err != nil {
		t.Fatalf("team-b exchange denied by team-a's quota: %v", err)
	}
}

// TestQuotaCountsSuccessfulExchangesOnly: denied exchanges do not
// consume quota.
func TestQuotaCountsSuccessfulExchangesOnly(t *testing.T) {
	b, db, _ := fixture(t)
	db.Agents["agt"].TeamID = "team-a"
	db.Policies["pol-team"] = &store.Policy{ID: "pol-team", TenantID: "tnt", TeamID: "team-a", Name: "team-a",
		AllowedTools: []string{"http.fetch"}, AllowedHosts: []string{"api.github.com"}, MaxCallsPerDay: 1, Enabled: true}
	// A denied exchange (wrong audience) must not consume quota.
	if _, err := exch(b, "grt", "evil.example"); err == nil {
		t.Fatal("exchange to ungranted audience succeeded")
	}
	if _, err := exch(b, "grt", "api.github.com"); err != nil {
		t.Fatalf("first allowed exchange denied (denied call consumed quota?): %v", err)
	}
}
