package broker

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/proof"
	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
)

// setPolicyRate mutates the seeded policy through the Store
// interface (the tests must not reach into the concrete DB).
func setPolicyRate(t *testing.T, b *Broker, fn func(*store.Policy)) {
	t.Helper()
	pol, ok := b.DB.Policy("pol")
	if !ok {
		t.Fatal("seed policy missing")
	}
	fn(pol)
	if err := b.DB.PutPolicy(pol); err != nil {
		t.Fatal(err)
	}
}

func exchangeReq() ExchangeRequest {
	return ExchangeRequest{AgentID: "agt", SessionID: "ses", GrantID: "grt", Audience: "api.github.com", Tool: "http.fetch"}
}

// --- rate limiting ---

func TestExchangeRateLimitedPerAgent(t *testing.T) {
	b, _ := testBroker(t)
	// Tighten the policy to 2/min, burst 2.
	setPolicyRate(t, b, func(p *store.Policy) { p.RateLimitPerMinute = 2; p.RateLimitBurst = 2 })
	for i := 0; i < 2; i++ {
		if _, err := b.Exchange(exchangeReq()); err != nil {
			t.Fatalf("call %d should be allowed: %v", i, err)
		}
	}
	_, err := b.Exchange(exchangeReq())
	if !errors.Is(err, ErrRateLimited) {
		t.Fatalf("3rd call in the minute should be rate limited, got %v", err)
	}
	// The breach must be audited.
	found := false
	for _, e := range b.DB.AuditList("", 10000) {
		if e.Action == "rate_limit" && e.Decision == "deny" && strings.Contains(e.Detail, "scope=agent") {
			found = true
		}
	}
	if !found {
		t.Fatal("rate-limit breach must be audited with scope=agent")
	}
}

func TestExchangeRateLimitedPerGrant(t *testing.T) {
	b, _ := testBroker(t)
	setPolicyRate(t, b, func(p *store.Policy) { p.RateLimitPerGrantPerMinute = 1; p.RateLimitBurst = 1 })
	if _, err := b.Exchange(exchangeReq()); err != nil {
		t.Fatalf("first call denied: %v", err)
	}
	_, err := b.Exchange(exchangeReq())
	if !errors.Is(err, ErrRateLimited) {
		t.Fatalf("second call for the same grant should be rate limited, got %v", err)
	}
}

func TestPolicyCanOnlyNarrowRateLimit(t *testing.T) {
	b, _ := testBroker(t)
	// A policy claiming 10000/min must not widen the defaults.
	setPolicyRate(t, b, func(p *store.Policy) {
		p.RateLimitPerMinute = 10000
		p.RateLimitBurst = 10000
		p.RateLimitPerGrantPerMinute = 10000
	})
	// The grant default (30/min, burst 8) still applies: 8 calls
	// succeed, the 9th is rate-limited despite the policy's
	// attempt to widen it.
	for i := 0; i < 9; i++ {
		_, err := b.Exchange(exchangeReq())
		if i < 8 && err != nil {
			t.Fatalf("call %d denied unexpectedly: %v", i, err)
		}
		if i == 8 && !errors.Is(err, ErrRateLimited) {
			t.Fatalf("9th call must hit the default grant ceiling, got %v", err)
		}
	}
}

func TestMintLeaseRateLimited(t *testing.T) {
	b, _ := testBroker(t)
	setPolicyRate(t, b, func(p *store.Policy) { p.RateLimitPerMinute = 1; p.RateLimitBurst = 1 })
	if _, err := b.MintLease("tnt", "agt", "aws-sts", 15*time.Minute); err != nil {
		t.Fatalf("first mint denied: %v", err)
	}
	if _, err := b.MintLease("tnt", "agt", "aws-sts", 15*time.Minute); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("second mint in the minute should be rate limited, got %v", err)
	}
}

// --- DPoP proof tokens ---

func TestExchangeIssuesDownstreamProof(t *testing.T) {
	b, _ := testBroker(t)
	d, err := proof.NewDPoP()
	if err != nil {
		t.Fatal(err)
	}
	b.ProofIssuer = d
	res, err := b.Exchange(ExchangeRequest{AgentID: "agt", SessionID: "ses", GrantID: "grt",
		Audience: "api.github.com", Tool: "http.fetch",
		DownstreamMethod: "GET", DownstreamURL: "https://api.github.com/repos"})
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if res.DPoPProof == "" || res.ProofType != "DPoP" {
		t.Fatalf("exchange with a downstream call must return a DPoP proof, got %+v", res)
	}
	// The proof must verify for exactly that call and token.
	if err := d.Verify(res.DPoPProof, proof.Claims{Method: "GET", URL: "https://api.github.com/repos",
		AccessTokenHash: proof.AccessTokenHash(res.AccessToken)}); err != nil {
		t.Fatalf("issued proof must verify: %v", err)
	}
}

func TestExchangeNoProofWithoutDownstreamCall(t *testing.T) {
	b, _ := testBroker(t)
	d, _ := proof.NewDPoP()
	b.ProofIssuer = d
	res, err := b.Exchange(exchangeReq())
	if err != nil {
		t.Fatal(err)
	}
	if res.DPoPProof != "" {
		t.Fatal("exchange without a downstream call must not mint a proof")
	}
}

func TestExchangeProofEnforcement(t *testing.T) {
	b, _ := testBroker(t)
	d, _ := proof.NewDPoP()
	b.ProofVerifier = d
	b.EnforceProof = true
	// No proof at all.
	if _, err := b.Exchange(exchangeReq()); !errors.Is(err, ErrProofRequired) {
		t.Fatalf("enforced exchange without a proof must fail with proof_token_required, got %v", err)
	}
	// Proof for the wrong audience.
	bad, _ := d.Issue(proof.Claims{Method: "POST", URL: "api.evil.example"})
	if _, err := b.Exchange(ExchangeRequest{AgentID: "agt", SessionID: "ses", GrantID: "grt",
		Audience: "api.github.com", Tool: "http.fetch", ProofToken: bad}); !errors.Is(err, ErrProofRequired) {
		t.Fatalf("proof for another audience must be rejected, got %v", err)
	}
	// Valid proof.
	good, _ := d.Issue(proof.Claims{Method: "POST", URL: "api.github.com"})
	if _, err := b.Exchange(ExchangeRequest{AgentID: "agt", SessionID: "ses", GrantID: "grt",
		Audience: "api.github.com", Tool: "http.fetch", ProofToken: good}); err != nil {
		t.Fatalf("valid proof must allow the exchange: %v", err)
	}
	// Replayed proof must fail.
	if _, err := b.Exchange(ExchangeRequest{AgentID: "agt", SessionID: "ses", GrantID: "grt",
		Audience: "api.github.com", Tool: "http.fetch", ProofToken: good}); !errors.Is(err, ErrProofRequired) {
		t.Fatalf("replayed proof must be rejected, got %v", err)
	}
}

// --- exception tokens ---

func exceptionReq() ExceptionTokenRequest {
	return ExceptionTokenRequest{TenantID: "tnt", AgentID: "agt", SessionID: "ses", GrantID: "grt",
		Audience: "api.github.com", Scopes: []string{"repo:read"},
		Justification: "gh CLI cannot proxy", CreatedBy: "admin@acme.example"}
}

func TestMintExceptionToken(t *testing.T) {
	b, _ := testBroker(t)
	res, err := b.MintExceptionToken(exceptionReq())
	if err != nil {
		t.Fatalf("mint exception: %v", err)
	}
	if res.Token == "" || res.Exception == nil {
		t.Fatal("exception mint must return a token and a record")
	}
	if res.Exception.DPoPBound {
		t.Fatal("no public key supplied, so the exception must not be DPoP-bound")
	}
	if got, ok := b.DB.TokenException(res.Exception.ID); !ok || got.Revoked {
		t.Fatal("exception must be stored and live")
	}
	// The token VALUE must never be stored — only its hash.
	if got, _ := b.DB.TokenException(res.Exception.ID); got.TokenHash == res.Token {
		t.Fatal("token value must not be stored")
	}
	// Audit must record the mint with the justification.
	found := false
	for _, e := range b.DB.AuditList("", 10000) {
		if e.Action == "token_exception_mint" && strings.Contains(e.Detail, "gh CLI cannot proxy") {
			found = true
		}
	}
	if !found {
		t.Fatal("exception mint must be audited with its justification")
	}
}

func TestMintExceptionTokenNarrowsScopes(t *testing.T) {
	b, _ := testBroker(t)
	req := exceptionReq()
	req.Scopes = []string{"repo:write"} // not in the grant
	if _, err := b.MintExceptionToken(req); err == nil {
		t.Fatal("exception scopes wider than the grant must be refused")
	}
	req.Scopes = []string{}
	if _, err := b.MintExceptionToken(req); err == nil {
		t.Fatal("empty exception scopes must be refused")
	}
}

func TestMintExceptionTokenTTLBounds(t *testing.T) {
	b, _ := testBroker(t)
	req := exceptionReq()
	req.TTLSeconds = 60 // below the 5-minute floor
	if _, err := b.MintExceptionToken(req); err == nil {
		t.Fatal("TTL below 5 minutes must be refused")
	}
	req.TTLSeconds = 3600 // above the 15-minute ceiling
	if _, err := b.MintExceptionToken(req); err == nil {
		t.Fatal("TTL above 15 minutes must be refused")
	}
	req.TTLSeconds = 300
	if _, err := b.MintExceptionToken(req); err != nil {
		t.Fatalf("5-minute TTL must be allowed: %v", err)
	}
}

func TestMintExceptionTokenRequiresJustification(t *testing.T) {
	b, _ := testBroker(t)
	req := exceptionReq()
	req.Justification = "   "
	if _, err := b.MintExceptionToken(req); err == nil {
		t.Fatal("an exception without a justification must be refused")
	}
}

func TestExceptionRevokedOnSessionEnd(t *testing.T) {
	b, _ := testBroker(t)
	res, err := b.MintExceptionToken(exceptionReq())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Revoke("session", "ses", "session ended"); err != nil {
		t.Fatal(err)
	}
	if got, _ := b.DB.TokenException(res.Exception.ID); !got.Revoked {
		t.Fatal("exception token must be auto-revoked when its session ends")
	}
}

func TestExceptionRevokedOnGrantRevoke(t *testing.T) {
	b, _ := testBroker(t)
	res, err := b.MintExceptionToken(exceptionReq())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Revoke("grant", "grt", "grant withdrawn"); err != nil {
		t.Fatal(err)
	}
	if got, _ := b.DB.TokenException(res.Exception.ID); !got.Revoked {
		t.Fatal("exception token must be revoked when its grant is revoked")
	}
}

func TestVerifyExceptionProof(t *testing.T) {
	b, _ := testBroker(t)
	// Caller holds its own Ed25519 key; broker records the public half.
	d, _ := proof.NewDPoP()
	jwk, _ := d.PublicKey()
	req := exceptionReq()
	req.PublicKeyX = jwk["x"]
	res, err := b.MintExceptionToken(req)
	if err != nil {
		t.Fatal(err)
	}
	if !res.DPoPBound {
		t.Fatal("exception with a public key must be DPoP-bound")
	}
	// A proof signed by the caller's key, for the right call, verifies.
	pt, _ := d.Issue(proof.Claims{Method: "GET", URL: "https://api.github.com/repos"})
	if err := b.VerifyExceptionProof(res.Exception.ID, pt, "GET", "https://api.github.com/repos"); err != nil {
		t.Fatalf("valid exception proof must verify: %v", err)
	}
	// Wrong method does not.
	pt2, _ := d.Issue(proof.Claims{Method: "GET", URL: "https://api.github.com/repos"})
	if err := b.VerifyExceptionProof(res.Exception.ID, pt2, "POST", "https://api.github.com/repos"); err == nil {
		t.Fatal("proof for GET must not verify a POST")
	}
	// A non-DPoP exception cannot be proof-verified.
	res2, err := b.MintExceptionToken(exceptionReq())
	if err != nil {
		t.Fatal(err)
	}
	pt3, _ := d.Issue(proof.Claims{Method: "GET", URL: "https://api.github.com/repos"})
	if err := b.VerifyExceptionProof(res2.Exception.ID, pt3, "GET", "https://api.github.com/repos"); err == nil {
		t.Fatal("a bearer exception must refuse proof verification")
	}
}
