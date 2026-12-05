package broker

import (
	"sync"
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

// TestQuotaReserveRaceAtCap: 20 exchanges racing at a team cap of 1
// (v1.2 atomic reserve) — exactly one succeeds. Each goroutine uses
// its own session so the test measures the quota gate, not session
// bookkeeping.
func TestQuotaReserveRaceAtCap(t *testing.T) {
	b, db, _ := fixture(t)
	db.Agents["agt"].TeamID = "team-a"
	db.Policies["pol-team"] = &store.Policy{ID: "pol-team", TenantID: "tnt", TeamID: "team-a", Name: "team-a",
		AllowedTools: []string{"http.fetch"}, AllowedHosts: []string{"api.github.com"}, MaxCallsPerDay: 1, Enabled: true}
	const racers = 20
	// Create all sessions up front: the goroutines must not write
	// to the shared session map concurrently (that would be a test
	// race, not a quota race).
	sessions := make([]string, racers)
	for i := 0; i < racers; i++ {
		sesID := "ses-race-" + string(rune('a'+i))
		db.Sessions[sesID] = &store.Session{ID: sesID, AgentID: "agt", TenantID: "tnt", ExpiresAt: time.Now().Add(time.Hour)}
		sessions[i] = sesID
	}
	var wg sync.WaitGroup
	okCount := 0
	var mu sync.Mutex
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			_, err := b.Exchange(ExchangeRequest{AgentID: "agt", SessionID: sessions[n], GrantID: "grt", Audience: "api.github.com", Tool: "http.fetch"})
			if err == nil {
				mu.Lock()
				okCount++
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	if okCount != 1 {
		t.Fatalf("want exactly 1 successful exchange at cap 1, got %d", okCount)
	}
	if team, tenant := db.QuotaCounts("tnt", "team-a"); team != 1 || tenant != 1 {
		t.Fatalf("counts after race: team=%d tenant=%d, want 1/1", team, tenant)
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
