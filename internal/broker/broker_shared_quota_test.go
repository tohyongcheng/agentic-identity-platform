package broker

import (
	"testing"

	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
)

// TestQuotaSharedAcrossBrokers (v1.1, merged into v1.2): two brokers
// over the same store share one daily-quota counter — the second
// broker sees the first broker's successful exchanges. This is the
// multi-replica shape: in server mode the store is Postgres, so two
// replicas enforce one ceiling instead of replicas × cap.
//
// The v1.1 form of this test drove the broker through a separate
// QuotaStore seam (Counts/Increment). That seam is superseded by
// the v1.2 atomic reserve: the exchange path now reserves through
// db.QuotaReserve on the Store interface, so the test exercises
// the same property through Exchange itself.
func TestQuotaSharedAcrossBrokers(t *testing.T) {
	b1, db, _ := fixture(t)
	b2 := &Broker{DB: db, Vault: b1.Vault, Providers: b1.Providers, Policies: b1.Policies}
	db.Agents["agt"].TeamID = "team-a"
	db.Policies["pol-team"] = &store.Policy{ID: "pol-team", TenantID: "tnt", TeamID: "team-a", Name: "team-a",
		AllowedTools: []string{"http.fetch"}, AllowedHosts: []string{"api.github.com"}, MaxCallsPerDay: 1, Enabled: true}

	if _, err := exch(b1, "grt", "api.github.com"); err != nil {
		t.Fatalf("first exchange (broker 1): %v", err)
	}
	// Broker 2 sees broker 1's count: the team cap is already hit.
	if _, err := exch(b2, "grt", "api.github.com"); err == nil {
		t.Fatal("broker 2 exchanged past a quota already consumed via broker 1")
	}
}
