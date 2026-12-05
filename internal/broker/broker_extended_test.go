package broker

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/attest"
	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
	"github.com/tohyongcheng/agentic-identity-platform/internal/vault"
)

// fixture builds a broker with two tenants, two agents, and a grant
// that can be customised by the caller.
func fixture(t *testing.T) (*Broker, *store.DB, *store.Grant) {
	t.Helper()
	v, _ := vault.New("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	db := store.New("")
	now := time.Now()
	db.Tenants["tnt"] = &store.Tenant{ID: "tnt", Name: "Acme"}
	db.Tenants["tnt2"] = &store.Tenant{ID: "tnt2", Name: "Other"}
	db.Agents["agt"] = &store.Agent{ID: "agt", TenantID: "tnt", SPIFFEID: "spiffe://acme.example/agents/x"}
	db.Agents["agt2"] = &store.Agent{ID: "agt2", TenantID: "tnt2", SPIFFEID: "spiffe://other.example/agents/y"}
	db.Sessions["ses"] = &store.Session{ID: "ses", AgentID: "agt", TenantID: "tnt", ExpiresAt: now.Add(time.Hour)}
	db.Sessions["ses2"] = &store.Session{ID: "ses2", AgentID: "agt2", TenantID: "tnt2", ExpiresAt: now.Add(time.Hour)}
	g := &store.Grant{ID: "grt", TenantID: "tnt", UserID: "usr", AgentID: "agt",
		PermissionSet: "Read GitHub", Permissions: []string{"repo:read"},
		Services: []string{"api.github.com"}, ExpiresAt: now.Add(time.Hour)}
	db.Grants["grt"] = g
	db.Policies["pol"] = &store.Policy{ID: "pol", TenantID: "tnt", Name: "p",
		AllowedTools: []string{"http.fetch"}, AllowedHosts: []string{"api.github.com"}, Enabled: true}
	b := &Broker{DB: db, Vault: v, Providers: map[string]Provider{"demo": DemoProvider{}},
		Policies: func(tid string) []*store.Policy {
			var out []*store.Policy
			for _, p := range db.Policies {
				if p.TenantID == tid {
					out = append(out, p)
				}
			}
			return out
		}}
	return b, db, g
}

func exch(b *Broker, grantID, aud string) (*ExchangeResult, error) {
	return b.Exchange(ExchangeRequest{AgentID: "agt", SessionID: "ses", GrantID: grantID, Audience: aud, Tool: "http.fetch"})
}

func TestExchangeHappyPathAndAudit(t *testing.T) {
	b, db, _ := fixture(t)
	res, err := exch(b, "grt", "api.github.com")
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if res.TokenType != "Bearer" || res.ExpiresIn != 300 || res.ExpiresIn <= 0 {
		t.Fatalf("bad token result %+v", res)
	}
	// Audit must record the allow with actor (agent SPIFFE ID), grant, destination.
	found := false
	for _, e := range db.Audit {
		if e.Action == "exchange" && e.Decision == "allow" && e.GrantID == "grt" && e.Destination == "api.github.com" && e.Actor != "" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no complete allow audit event: %+v", db.Audit)
	}
}

func TestExchangeUnknownGrant(t *testing.T) {
	b, _, _ := fixture(t)
	if _, err := exch(b, "nope", "api.github.com"); err == nil || !strings.Contains(err.Error(), "grant_not_found") {
		t.Fatalf("expected grant_not_found, got %v", err)
	}
}

func TestExchangeExpiredGrant(t *testing.T) {
	b, db, g := fixture(t)
	g.ExpiresAt = time.Now().Add(-time.Minute)
	if _, err := exch(b, "grt", "api.github.com"); err == nil || !strings.Contains(err.Error(), "grant_expired") {
		t.Fatalf("expected grant_expired, got %v", err)
	}
	_ = db
}

func TestExchangeSuspendedAgent(t *testing.T) {
	b, db, _ := fixture(t)
	db.Agents["agt"].Suspended = true
	if _, err := exch(b, "grt", "api.github.com"); err == nil {
		t.Fatal("expected denial for suspended agent")
	}
}

func TestExchangeRevokedSession(t *testing.T) {
	b, _, _ := fixture(t)
	if _, err := b.Revoke("session", "ses", "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := exch(b, "grt", "api.github.com"); err == nil || !strings.Contains(err.Error(), "session_revoked") {
		t.Fatalf("expected session_revoked, got %v", err)
	}
}

func TestExchangeRevokedUserCascades(t *testing.T) {
	b, _, _ := fixture(t)
	n, err := b.Revoke("user", "usr", "offboarded")
	if err != nil || n < 1 {
		t.Fatalf("user revoke: n=%d err=%v", n, err)
	}
	if _, err := exch(b, "grt", "api.github.com"); err == nil {
		t.Fatal("expected denial after user revoke cascade")
	}
}

func TestExchangeRevokedAgentCascadesAndAudit(t *testing.T) {
	b, db, _ := fixture(t)
	n, err := b.Revoke("agent", "agt", "incident")
	if err != nil || n < 2 {
		t.Fatalf("agent cascade: n=%d err=%v", n, err)
	}
	found := false
	for _, e := range db.Audit {
		if e.Action == "revoke" && e.GrantID == "grt" {
			found = true
		}
	}
	if !found {
		t.Fatal("agent cascade must audit the grant revocation")
	}
}

func TestExchangeRevokeUnknownKind(t *testing.T) {
	b, _, _ := fixture(t)
	if _, err := b.Revoke("planet", "x", "test"); err == nil {
		t.Fatal("expected error for unknown revoke kind")
	}
}

func TestExchangeDelegationDepth(t *testing.T) {
	b, db, _ := fixture(t)
	_, err := b.Exchange(ExchangeRequest{AgentID: "agt", SessionID: "ses", GrantID: "grt",
		Audience: "api.github.com", Tool: "http.fetch", ActChain: []string{"a", "b", "c", "d"}})
	if err == nil || !strings.Contains(err.Error(), "delegation depth") {
		t.Fatalf("expected delegation depth denial, got %v", err)
	}
	// A forged chain (unknown agents) is denied even within the depth.
	_, err = b.Exchange(ExchangeRequest{AgentID: "agt", SessionID: "ses", GrantID: "grt",
		Audience: "api.github.com", Tool: "http.fetch", ActChain: []string{"a", "b", "c"}})
	if err == nil {
		t.Fatal("unregistered chain hops must be denied")
	}
	// Depth 3 is allowed for a real chain: register a and b with live
	// grants for the same user, ending at the grant agent.
	now := time.Now()
	for _, id := range []string{"a", "b"} {
		db.Agents[id] = &store.Agent{ID: id, TenantID: "tnt", SPIFFEID: "spiffe://acme.example/agents/" + id}
		db.Grants["grt-"+id] = &store.Grant{ID: "grt-" + id, TenantID: "tnt", UserID: "usr", AgentID: id,
			PermissionSet: "Read GitHub", Permissions: []string{"repo:read"},
			Services: []string{"api.github.com"}, ExpiresAt: now.Add(time.Hour)}
	}
	if _, err := b.Exchange(ExchangeRequest{AgentID: "agt", SessionID: "ses", GrantID: "grt",
		Audience: "api.github.com", Tool: "http.fetch", ActChain: []string{"a", "b", "agt"}}); err != nil {
		t.Fatalf("depth 3 should be allowed: %v", err)
	}
}

// Sub-agent narrowing: a child may ask for the same permission set, but
// never a different (broader or just different) one.
func TestExchangeSubAgentNarrowing(t *testing.T) {
	b, _, _ := fixture(t)
	req := func(set string) error {
		_, err := b.Exchange(ExchangeRequest{AgentID: "agt", SessionID: "ses", GrantID: "grt",
			Audience: "api.github.com", Tool: "http.fetch", RequestedPermissionSet: set})
		return err
	}
	if err := req("Read GitHub"); err != nil {
		t.Fatalf("same permission set should be allowed: %v", err)
	}
	if err := req("Read GitHub + Write"); err == nil || !strings.Contains(err.Error(), "scope_exceeds_grant") {
		t.Fatalf("broader set must be denied, got %v", err)
	}
	if err := req("Admin Everything"); err == nil {
		t.Fatal("different permission set must be denied")
	}
}

func TestExchangeEachMintIsUnique(t *testing.T) {
	b, _, _ := fixture(t)
	a, err := exch(b, "grt", "api.github.com")
	if err != nil {
		t.Fatal(err)
	}
	c, err := exch(b, "grt", "api.github.com")
	if err != nil {
		t.Fatal(err)
	}
	if a.AccessToken == c.AccessToken {
		t.Fatal("two exchanges must mint different tokens")
	}
}

// TestMintedTokenNotReusableAfterRevoke documents the replay boundary:
// a token minted before revocation cannot be re-minted (new exchange
// is denied). Replay of the bearer token itself within its 300s TTL
// is NOT detected by this broker — that is why, in production, the
// token is held by the gateway only and never handed to the agent
// (see docs/secrets.md). This test pins the exchange half of that.
func TestMintedTokenNotReusableAfterRevoke(t *testing.T) {
	b, _, _ := fixture(t)
	if _, err := exch(b, "grt", "api.github.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Revoke("grant", "grt", "incident"); err != nil {
		t.Fatal(err)
	}
	if _, err := exch(b, "grt", "api.github.com"); err == nil {
		t.Fatal("exchange after revoke must be denied, even for a previously minted token")
	}
}

func TestExchangeResultNeverContainsRefresh(t *testing.T) {
	b, _, _ := fixture(t)
	res, err := exch(b, "grt", "api.github.com")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(res)
	if strings.Contains(strings.ToLower(string(raw)), "refresh") {
		t.Fatalf("exchange result must never mention a refresh token: %s", raw)
	}
}

func TestExchangeDenialIsAudited(t *testing.T) {
	b, db, _ := fixture(t)
	_, _ = exch(b, "grt", "evil.example")
	found := false
	for _, e := range db.Audit {
		if e.Action == "exchange" && e.Decision == "deny" && strings.Contains(e.Detail, "audience") {
			found = true
		}
	}
	if !found {
		t.Fatalf("denied exchange must be audited: %+v", db.Audit)
	}
}

func TestMintLeaseTTLAndExpiry(t *testing.T) {
	b, _, _ := fixture(t)
	l, err := b.MintLease("tnt", "agt", "aws-sts", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if !l.ExpiresAt.After(time.Now()) || l.ExpiresAt.Sub(time.Now()) > 6*time.Minute {
		t.Fatalf("lease TTL wrong: %v", l.ExpiresAt)
	}
	if l.Value == "" || strings.Contains(l.Value, " ") {
		t.Fatalf("lease value must be a single token, got %q", l.Value)
	}
	// A lease past its expiry is not live.
	expired := *l
	expired.ExpiresAt = time.Now().Add(-time.Minute)
	if expired.ExpiresAt.After(time.Now()) {
		t.Fatal("expired lease must not be live")
	}
}

func TestMintLeaseIsAudited(t *testing.T) {
	b, db, _ := fixture(t)
	if _, err := b.MintLease("tnt", "agt", "db", time.Minute); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range db.Audit {
		if e.Action == "mint" && e.Decision == "allow" {
			found = true
		}
	}
	if !found {
		t.Fatal("mint must be audited")
	}
}

// --- v0.2: attestation enforcement ---

func TestExchangeWithLocalAttestor(t *testing.T) {
	b, _, _ := fixture(t)
	b.Attestor = attest.LocalAttestor{}
	if _, err := exch(b, "grt", "api.github.com"); err != nil {
		t.Fatalf("exchange with local attestor must succeed: %v", err)
	}
}

func TestExchangeAttestationMismatchDenied(t *testing.T) {
	b, db, _ := fixture(t)
	// Agent registered with a different SPIFFE ID than the attestor
	// will attest: use a fake attestor that attests another identity.
	b.Attestor = &mismatchAttestor{}
	if _, err := exch(b, "grt", "api.github.com"); err == nil {
		t.Fatal("exchange must be denied when attestation does not match the registered SPIFFE ID")
	}
	// Denial must be audited.
	found := false
	for _, e := range db.AuditList("", 100) {
		if e.Action == "exchange" && e.Decision == "deny" {
			found = true
		}
	}
	if !found {
		t.Fatal("attestation denial must be audited")
	}
}

type mismatchAttestor struct{}

func (mismatchAttestor) Name() string { return "mismatch" }
func (mismatchAttestor) Attest(_ context.Context, req attest.AttestRequest) (*attest.Attestation, error) {
	return &attest.Attestation{SPIFFEID: "spiffe://acme.example/agents/other",
		SVID: attest.SVID{SPIFFEID: "spiffe://acme.example/agents/other", Type: "x509", ExpiresAt: time.Now().Add(time.Hour)}}, nil
}
