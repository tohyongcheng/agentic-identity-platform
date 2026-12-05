package broker

import (
	"errors"
	"testing"

	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
)

// TestQuotaSharedAcrossBrokers (v1.1): two brokers over the same
// store share one daily-quota counter — the second broker sees the
// first broker's successful exchanges. This is the multi-replica
// shape: in server mode the store is Postgres, so two replicas
// enforce one ceiling instead of replicas × cap.
func TestQuotaSharedAcrossBrokers(t *testing.T) {
	b1, db, _ := fixture(t)
	b1.QuotaStore = db // store.DB implements store.QuotaBackend
	b2 := &Broker{DB: db, Vault: b1.Vault, Providers: b1.Providers, Policies: b1.Policies, QuotaStore: db}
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

// TestQuotaStoreFailureIsFailOpen (v1.1): a shared-store error
// must not deny exchanges — quota fails open, every other
// decision still fails closed.
func TestQuotaStoreFailureIsFailOpen(t *testing.T) {
	b, _, _ := fixture(t)
	b.QuotaStore = &failingQuotaStore{}
	if _, err := exch(b, "grt", "api.github.com"); err != nil {
		t.Fatalf("exchange denied by a failing quota store: %v", err)
	}
}

type failingQuotaStore struct{}

func (f *failingQuotaStore) Counts(day, tenantID, teamID string) (int, int, error) {
	return 0, 0, errQuotaDown
}
func (f *failingQuotaStore) Increment(day, tenantID, teamID string) error {
	return errQuotaDown
}

var errQuotaDown = errors.New("quota store down")
