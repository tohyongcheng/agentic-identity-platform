package broker

import (
	"testing"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
	"github.com/tohyongcheng/agentic-identity-platform/internal/vault"
)

// recordingProvider is a test OAuth provider that records the
// refresh token it is handed, so a test can prove replica B's
// exchange decrypted the refresh token sealed by replica A.
type recordingProvider struct{ seenRefresh string }

func (p *recordingProvider) Name() string { return "github" }
func (p *recordingProvider) Mint(refresh string, _ []string, audience string) (string, int, error) {
	p.seenRefresh = refresh
	return "gh_at_recorded", 300, nil
}

// TestTwoReplicaExchangeSharedDEK (v1.4) is the end-to-end proof at
// the broker layer: replica A seals a connection's refresh token
// under its per-team DEK; replica B — a separate Broker with a
// separate Vault instance, sharing only the DEK store and the
// tenant's grants — exchanges with it successfully, and the
// provider receives the original plaintext refresh token.
//
// The shared in-memory DB stands in for Postgres here (the store
// already shares grants/connections across replicas); the vault
// cross-replica path is what v1.4 adds, and it is also covered
// against real Postgres in vault.TestSharedDEKLiveTwoReplicas.
func TestTwoReplicaExchangeSharedDEK(t *testing.T) {
	const master = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	// The DEK store is shared; each replica gets its own Vault.
	dekStore := &memDEKStoreForBroker{}
	vaultA, err := vault.NewWithStore(master, dekStore)
	if err != nil {
		t.Fatal(err)
	}
	vaultB, err := vault.NewWithStore(master, dekStore)
	if err != nil {
		t.Fatal(err)
	}
	// Replica A seals the connection's refresh token.
	enc, err := vaultA.EncryptRefreshFor("tnt", "team-a", "github-refresh-abc")
	if err != nil {
		t.Fatal(err)
	}

	db := store.New("")
	now := time.Now()
	db.Tenants["tnt"] = &store.Tenant{ID: "tnt", Name: "Acme"}
	db.Teams["team-a"] = &store.Team{ID: "team-a", TenantID: "tnt", Name: "Platform"}
	db.Users["usr"] = &store.User{ID: "usr", TenantID: "tnt", TeamID: "team-a", Email: "user@acme.example", Role: store.RoleUser}
	db.Agents["agt"] = &store.Agent{ID: "agt", TenantID: "tnt", TeamID: "team-a", SPIFFEID: "spiffe://acme.example/agents/x", Capabilities: []string{"repo:read"}}
	db.Sessions["ses"] = &store.Session{ID: "ses", AgentID: "agt", TenantID: "tnt", UserID: "usr", ExpiresAt: now.Add(time.Hour)}
	db.Grants["grt"] = &store.Grant{ID: "grt", TenantID: "tnt", UserID: "usr", AgentID: "agt",
		PermissionSet: "Read GitHub", Permissions: []string{"repo:read"},
		Services: []string{"api.github.com"}, ExpiresAt: now.Add(time.Hour)}
	db.Policies["pol"] = &store.Policy{ID: "pol", TenantID: "tnt", Name: "p",
		AllowedTools: []string{"http.fetch"}, AllowedHosts: []string{"api.github.com"}, Enabled: true}
	db.Connections["con"] = &store.Connection{ID: "con", TenantID: "tnt", UserID: "usr",
		Provider: "github", EncryptedRefresh: enc, Scopes: []string{"repo:read"}, CreatedAt: now}

	prov := &recordingProvider{}
	// Replica B: its own Broker and Vault, same DB and DEK store.
	b := &Broker{DB: db, Vault: vaultB, Providers: map[string]Provider{"github": prov},
		Policies: func(tid string) []*store.Policy { return []*store.Policy{db.Policies["pol"]} }}
	res, err := b.Exchange(ExchangeRequest{AgentID: "agt", SessionID: "ses", GrantID: "grt", Audience: "api.github.com", Tool: "http.fetch"})
	if err != nil {
		t.Fatalf("replica B exchange failed: %v", err)
	}
	if res.AccessToken != "gh_at_recorded" {
		t.Fatalf("unexpected access token %q", res.AccessToken)
	}
	if prov.seenRefresh != "github-refresh-abc" {
		t.Fatalf("provider must receive the plaintext refresh sealed by replica A, got %q", prov.seenRefresh)
	}
}

// memDEKStoreForBroker adapts the vault package's test double shape
// for the broker test (the broker package cannot import vault's
// internal test helpers). It is a minimal in-memory DEKStore with
// insert-if-absent semantics.
type memDEKStoreForBroker struct {
	rows map[string]vault.StoredDEK
}

func (s *memDEKStoreForBroker) LoadDEKs(tenantID, teamID string) ([]vault.StoredDEK, error) {
	var out []vault.StoredDEK
	for _, d := range s.rows {
		if d.TenantID == tenantID && d.TeamID == teamID {
			out = append(out, d)
		}
	}
	return out, nil
}

func (s *memDEKStoreForBroker) LoadAllDEKs() ([]vault.StoredDEK, error) {
	var out []vault.StoredDEK
	for _, d := range s.rows {
		out = append(out, d)
	}
	return out, nil
}

func (s *memDEKStoreForBroker) InsertDEK(d vault.StoredDEK) error {
	if s.rows == nil {
		s.rows = map[string]vault.StoredDEK{}
	}
	k := d.TenantID + "|" + d.TeamID + "|" + itoa(d.Version)
	if _, ok := s.rows[k]; ok {
		return nil
	}
	s.rows[k] = d
	return nil
}

func (s *memDEKStoreForBroker) UpdateDEK(d vault.StoredDEK) error {
	if s.rows == nil {
		s.rows = map[string]vault.StoredDEK{}
	}
	s.rows[d.TenantID+"|"+d.TeamID+"|"+itoa(d.Version)] = d
	return nil
}

func (s *memDEKStoreForBroker) DeleteDEKs(tenantID, teamID string) (int, error) {
	n := 0
	for k, d := range s.rows {
		if d.TenantID == tenantID && d.TeamID == teamID {
			delete(s.rows, k)
			n++
		}
	}
	return n, nil
}

func (s *memDEKStoreForBroker) DeleteTenantDEKs(tenantID string) (int, error) {
	n := 0
	for k, d := range s.rows {
		if d.TenantID == tenantID {
			delete(s.rows, k)
			n++
		}
	}
	return n, nil
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
