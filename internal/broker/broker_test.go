package broker

import (
	"strings"
	"testing"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/policy"
	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
	"github.com/tohyongcheng/agentic-identity-platform/internal/vault"
)

func testBroker(t *testing.T) (*Broker, *store.Grant) {
	t.Helper()
	v, err := vault.New("")
	if err == nil {
		t.Fatal("expected ephemeral-key warning")
	}
	_ = v
	v2, _ := vault.New("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	db := store.New("")
	now := time.Now()
	db.Tenants["tnt"] = &store.Tenant{ID: "tnt", Name: "Acme"}
	db.Agents["agt"] = &store.Agent{ID: "agt", TenantID: "tnt", SPIFFEID: "spiffe://acme.example/agents/x", Capabilities: []string{"repo:read"}}
	db.Sessions["ses"] = &store.Session{ID: "ses", AgentID: "agt", TenantID: "tnt", ExpiresAt: now.Add(time.Hour)}
	g := &store.Grant{ID: "grt", TenantID: "tnt", UserID: "usr", AgentID: "agt",
		PermissionSet: "Read GitHub", Permissions: []string{"repo:read"},
		Services: []string{"api.github.com"}, ExpiresAt: now.Add(time.Hour)}
	db.Grants["grt"] = g
	db.Policies["pol"] = &store.Policy{ID: "pol", TenantID: "tnt", Name: "p",
		AllowedTools: []string{"http.fetch"}, AllowedHosts: []string{"api.github.com"}, Enabled: true}
	b := &Broker{DB: db, Vault: v2, Providers: map[string]Provider{"demo": DemoProvider{}},
		Policies: func(tid string) []*store.Policy { return []*store.Policy{db.Policies["pol"]} }}
	_ = policy.Allow
	return b, g
}

func TestExchangeSuccess(t *testing.T) {
	b, _ := testBroker(t)
	res, err := b.Exchange(ExchangeRequest{AgentID: "agt", SessionID: "ses", GrantID: "grt", Audience: "api.github.com", Tool: "http.fetch"})
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if !res.Demo || res.ExpiresIn != 300 || res.Audience != "api.github.com" {
		t.Fatalf("unexpected result %+v", res)
	}
	if len(b.DB.AuditList("", 10000)) == 0 {
		t.Fatal("exchange must write an audit event")
	}
}

func TestExchangeDeniedWrongAudience(t *testing.T) {
	b, _ := testBroker(t)
	_, err := b.Exchange(ExchangeRequest{AgentID: "agt", SessionID: "ses", GrantID: "grt", Audience: "evil.example", Tool: "http.fetch"})
	if err == nil {
		t.Fatal("expected audience denial")
	}
}

func TestExchangeDeniedAfterRevoke(t *testing.T) {
	b, _ := testBroker(t)
	if _, err := b.Revoke("grant", "grt", "test"); err != nil {
		t.Fatal(err)
	}
	_, err := b.Exchange(ExchangeRequest{AgentID: "agt", SessionID: "ses", GrantID: "grt", Audience: "api.github.com", Tool: "http.fetch"})
	if err == nil {
		t.Fatal("expected denial after revoke")
	}
}

func TestRevokeAgentCascades(t *testing.T) {
	b, _ := testBroker(t)
	n, err := b.Revoke("agent", "agt", "incident")
	if err != nil || n < 2 {
		t.Fatalf("expected cascade, got n=%d err=%v", n, err)
	}
	if g, _ := b.DB.Grant("grt"); !g.Revoked {
		t.Fatal("grant should be revoked by agent cascade")
	}
}

func TestMintLease(t *testing.T) {
	b, _ := testBroker(t)
	l, err := b.MintLease("tnt", "agt", "aws-sts", 15*time.Minute)
	if err != nil || l.Value == "" {
		t.Fatalf("mint lease: %v", err)
	}
	if _, ok := b.DB.Lease(l.ID); !ok {
		t.Fatal("lease not recorded")
	}
}

// fakeProvider is a test-only real-provider stand-in.
type fakeProvider struct {
	name        string
	token       string
	lastRefresh string
}

func (f *fakeProvider) Name() string { return f.name }
func (f *fakeProvider) Mint(refresh string, _ []string, _ string) (string, int, error) {
	f.lastRefresh = refresh
	return f.token, 300, nil
}

func TestExchangeRoutesToRealProviderByAudience(t *testing.T) {
	b, _ := testBroker(t)
	// A GitHub connection for the user, backed by a fake provider.
	fake := &fakeProvider{name: "github", token: "ghp_real_token"}
	b.Providers["github"] = fake
	enc, _ := b.Vault.EncryptRefresh("tnt", "gh-refresh-1")
	b.DB.PutConnection(&store.Connection{ID: "con-gh", TenantID: "tnt", UserID: "usr", Provider: "github", EncryptedRefresh: enc})
	res, err := b.Exchange(ExchangeRequest{AgentID: "agt", SessionID: "ses", GrantID: "grt", Audience: "api.github.com", Tool: "http.fetch"})
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if res.Provider != "github" || res.Demo {
		t.Fatalf("github audience must mint via github, got %+v", res)
	}
	if res.AccessToken != "ghp_real_token" {
		t.Fatalf("token must come from the real provider, got %q", res.AccessToken)
	}
	if fake.lastRefresh != "gh-refresh-1" {
		t.Fatalf("provider must receive the decrypted refresh token, got %q", fake.lastRefresh)
	}
}

// A real provider that is not registered must fail loudly — the
// demo token must never be presented as a real provider token.
func TestExchangeRealProviderNotConfiguredFails(t *testing.T) {
	b, _ := testBroker(t)
	enc, _ := b.Vault.EncryptRefresh("tnt", "gh-refresh-1")
	b.DB.PutConnection(&store.Connection{ID: "con-gh", TenantID: "tnt", UserID: "usr", Provider: "github", EncryptedRefresh: enc})
	// No github provider registered in this broker.
	if _, err := b.Exchange(ExchangeRequest{AgentID: "agt", SessionID: "ses", GrantID: "grt", Audience: "api.github.com", Tool: "http.fetch"}); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Fatalf("unregistered real provider must fail with 'not configured', got %v", err)
	}
}

func TestExchangeDeniedForDeprovisionedUser(t *testing.T) {
	b, _ := testBroker(t)
	_ = b.DB.PutUser(&store.User{ID: "usr", TenantID: "tnt", Email: "u@acme.example", Role: store.RoleUser, Deprovisioned: true})
	if _, err := b.Exchange(ExchangeRequest{AgentID: "agt", SessionID: "ses", GrantID: "grt", Audience: "api.github.com", Tool: "http.fetch"}); err == nil || !strings.Contains(err.Error(), "user_deprovisioned") {
		t.Fatalf("deprovisioned user must be denied, got %v", err)
	}
}
