package broker

import (
	"testing"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
	"github.com/tohyongcheng/agentic-identity-platform/internal/vault"
)

// scopeProvider records the scopes it is asked to mint with.
type scopeProvider struct {
	lastScopes []string
}

func (p *scopeProvider) Name() string { return "demo" }
func (p *scopeProvider) Mint(_ string, scopes []string, _ string) (string, int, error) {
	p.lastScopes = append([]string(nil), scopes...)
	return "demo_at_x", 300, nil
}

func chainBroker(t *testing.T) (*Broker, *scopeProvider) {
	t.Helper()
	v, _ := vault.New("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	db := store.New("")
	now := time.Now()
	db.Tenants["tnt"] = &store.Tenant{ID: "tnt", Name: "Acme"}
	mkAgent := func(id string) {
		db.Agents[id] = &store.Agent{ID: id, TenantID: "tnt", SPIFFEID: "spiffe://acme.example/agents/" + id}
	}
	mkGrant := func(id, agentID string, perms []string) {
		db.Grants[id] = &store.Grant{ID: id, TenantID: "tnt", UserID: "usr", AgentID: agentID,
			PermissionSet: "ps", Permissions: perms, Services: []string{"api.github.com"}, ExpiresAt: now.Add(time.Hour)}
	}
	mkAgent("root")
	mkAgent("child")
	mkAgent("leaf")
	mkGrant("grt-root", "root", []string{"read", "write", "send"})
	mkGrant("grt-child", "child", []string{"read", "write"})
	mkGrant("grt-leaf", "leaf", []string{"read"})
	db.Sessions["ses"] = &store.Session{ID: "ses", AgentID: "leaf", TenantID: "tnt", ExpiresAt: now.Add(time.Hour)}
	db.Policies["pol"] = &store.Policy{ID: "pol", TenantID: "tnt", Name: "p",
		AllowedTools: []string{"http.fetch"}, AllowedHosts: []string{"api.github.com"}, Enabled: true}
	// Route through the "github" provider (not the demo fallback) so
	// the scope-recording provider actually mints.
	enc, err := v.EncryptRefresh("tnt", "gh-refresh-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.PutConnection(&store.Connection{ID: "con-gh", TenantID: "tnt", UserID: "usr", Provider: "github", EncryptedRefresh: enc}); err != nil {
		t.Fatal(err)
	}
	prov := &scopeProvider{}
	b := &Broker{DB: db, Vault: v, Providers: map[string]Provider{"github": prov},
		Policies: func(tid string) []*store.Policy { return []*store.Policy{db.Policies["pol"]} }}
	return b, prov
}

func TestExchangeChainMintsIntersectedScopes(t *testing.T) {
	b, prov := chainBroker(t)
	res, err := b.Exchange(ExchangeRequest{AgentID: "leaf", SessionID: "ses", GrantID: "grt-leaf",
		Audience: "api.github.com", Tool: "http.fetch", ActChain: []string{"root", "child", "leaf"}})
	if err != nil {
		t.Fatalf("chained exchange: %v", err)
	}
	// root {read,write,send} ∩ child {read,write} ∩ leaf {read} = {read}.
	if len(prov.lastScopes) != 1 || prov.lastScopes[0] != "read" {
		t.Fatalf("mint must use intersected scopes, got %v", prov.lastScopes)
	}
	if len(res.EffectivePermissions) != 1 || res.EffectivePermissions[0] != "read" {
		t.Fatalf("result must report effective permissions, got %+v", res)
	}
	// The audit record carries the full verified chain.
	evts := b.DB.AuditList("tnt", 10)
	found := false
	for _, e := range evts {
		if e.Action == "exchange" && e.Decision == "allow" && len(e.ActChain) == 3 {
			found = true
		}
	}
	if !found {
		t.Fatal("audit must record the full verified chain")
	}
}

func TestExchangeDirectCallAuditsFullChain(t *testing.T) {
	b, _ := chainBroker(t)
	if _, err := b.Exchange(ExchangeRequest{AgentID: "leaf", SessionID: "ses", GrantID: "grt-leaf",
		Audience: "api.github.com", Tool: "http.fetch"}); err != nil {
		t.Fatalf("direct exchange: %v", err)
	}
	evts := b.DB.AuditList("tnt", 10)
	for _, e := range evts {
		if e.Action == "exchange" && e.Decision == "allow" {
			if len(e.ActChain) != 1 || e.ActChain[0] != "leaf" {
				t.Fatalf("direct call audit chain must be [leaf], got %v", e.ActChain)
			}
			return
		}
	}
	t.Fatal("no allow audit event found")
}

func TestExchangeForgedChainDenied(t *testing.T) {
	b, _ := chainBroker(t)
	// "ghost" has no grant: the broker must verify, not trust.
	_, err := b.Exchange(ExchangeRequest{AgentID: "leaf", SessionID: "ses", GrantID: "grt-leaf",
		Audience: "api.github.com", Tool: "http.fetch", ActChain: []string{"root", "ghost", "leaf"}})
	if err == nil {
		t.Fatal("forged chain must be denied")
	}
	// Chain whose leaf is not the grant agent.
	_, err = b.Exchange(ExchangeRequest{AgentID: "leaf", SessionID: "ses", GrantID: "grt-leaf",
		Audience: "api.github.com", Tool: "http.fetch", ActChain: []string{"root", "child"}})
	if err == nil {
		t.Fatal("chain ending at another agent must be denied")
	}
}

func TestExchangeChainDepthRespectsTenantSetting(t *testing.T) {
	b, _ := chainBroker(t)
	tnt, _ := b.DB.Tenant("tnt")
	tnt.MaxDelegationDepth = 2
	if err := b.DB.PutTenant(tnt); err != nil {
		t.Fatal(err)
	}
	_, err := b.Exchange(ExchangeRequest{AgentID: "leaf", SessionID: "ses", GrantID: "grt-leaf",
		Audience: "api.github.com", Tool: "http.fetch", ActChain: []string{"root", "child", "leaf"}})
	if err == nil {
		t.Fatal("3-hop chain must be denied when tenant max depth is 2")
	}
	// 2-hop chain is within the limit.
	if _, err := b.Exchange(ExchangeRequest{AgentID: "leaf", SessionID: "ses", GrantID: "grt-leaf",
		Audience: "api.github.com", Tool: "http.fetch", ActChain: []string{"child", "leaf"}}); err != nil {
		t.Fatalf("2-hop chain within depth 2 must pass: %v", err)
	}
}
