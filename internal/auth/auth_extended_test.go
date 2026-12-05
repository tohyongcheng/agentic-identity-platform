package auth

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
)

// signJWT builds an RS256 JWT with the given key, kid, claims.
func signJWT(t *testing.T, key *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	hdr := map[string]any{"alg": "RS256", "kid": kid, "typ": "JWT"}
	hb, _ := json.Marshal(hdr)
	pb, _ := json.Marshal(claims)
	enc := func(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
	input := enc(hb) + "." + enc(pb)
	h := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, h[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + enc(sig)
}

func jwksServer(t *testing.T, keys map[string]*rsa.PublicKey) *httptest.Server {
	t.Helper()
	type jwk struct {
		Kid string `json:"kid"`
		Kty string `json:"kty"`
		N   string `json:"n"`
		E   string `json:"e"`
	}
	var ks []jwk
	for kid, pub := range keys {
		ks = append(ks, jwk{Kid: kid, Kty: "RSA",
			N: base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
			E: base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes())})
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": ks})
	}))
}

func testProvider(t *testing.T, clientID string) (*Provider, *rsa.PrivateKey, *httptest.Server) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	srv := jwksServer(t, map[string]*rsa.PublicKey{"k1": &key.PublicKey})
	p := &Provider{Name: "test", Issuer: "https://idp.example", ClientID: clientID, JWKSURL: srv.URL}
	return p, key, srv
}

func claims(exp time.Time, iss, aud string) map[string]any {
	return map[string]any{
		"sub": "user-1", "email": "user@example.com", "name": "Test User",
		"iss": iss, "aud": aud, "exp": exp.Unix(),
	}
}

func TestVerifyIDTokenHappyPath(t *testing.T) {
	p, key, srv := testProvider(t, "client-123")
	defer srv.Close()
	tok := signJWT(t, key, "k1", claims(time.Now().Add(time.Hour), "https://idp.example", "client-123"))
	email, name, sub, err := p.VerifyIDToken(tok)
	if err != nil {
		t.Fatalf("valid token must verify: %v", err)
	}
	if email != "user@example.com" || name != "Test User" || sub != "user-1" {
		t.Fatalf("claims wrong: %q %q %q", email, name, sub)
	}
}

func TestVerifyIDTokenFailures(t *testing.T) {
	p, key, srv := testProvider(t, "client-123")
	defer srv.Close()
	otherKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	cases := []struct {
		name string
		tok  string
	}{
		{"expired", signJWT(t, key, "k1", claims(time.Now().Add(-time.Hour), "https://idp.example", "client-123"))},
		{"wrong issuer", signJWT(t, key, "k1", claims(time.Now().Add(time.Hour), "https://evil.example", "client-123"))},
		{"wrong audience", signJWT(t, key, "k1", claims(time.Now().Add(time.Hour), "https://idp.example", "other-client"))},
		{"missing audience", signJWT(t, key, "k1", map[string]any{"sub": "u", "email": "e", "iss": "https://idp.example", "exp": time.Now().Add(time.Hour).Unix()})},
		{"wrong kid", signJWT(t, key, "unknown-kid", claims(time.Now().Add(time.Hour), "https://idp.example", "client-123"))},
		{"signed by other key", signJWT(t, otherKey, "k1", claims(time.Now().Add(time.Hour), "https://idp.example", "client-123"))},
		{"malformed", "not-a-jwt"},
		{"two parts only", "aaa.bbb"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, _, err := p.VerifyIDToken(tc.tok); err == nil {
				t.Fatalf("token must be rejected: %s", tc.name)
			}
		})
	}
	// "none" alg must be rejected.
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","kid":"k1"}`))
	pay := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"u","exp":9999999999}`))
	if _, _, _, err := p.VerifyIDToken(hdr + "." + pay + "."); err == nil {
		t.Fatal("alg=none must be rejected")
	}
	// Audience as a list containing the client is accepted.
	tok := signJWT(t, key, "k1", map[string]any{"sub": "u", "email": "e", "iss": "https://idp.example",
		"aud": []string{"other", "client-123"}, "exp": time.Now().Add(time.Hour).Unix()})
	if _, _, _, err := p.VerifyIDToken(tok); err != nil {
		t.Fatalf("list audience containing client must verify: %v", err)
	}
}

func TestPKCES256(t *testing.T) {
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	// RFC 7636 Appendix B example.
	want := "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	if got := CodeChallengeS256(verifier); got != want {
		t.Fatalf("S256 challenge mismatch: got %q want %q", got, want)
	}
	// Challenge is deterministic and is not the verifier itself.
	if CodeChallengeS256(verifier) == verifier {
		t.Fatal("S256 challenge must not equal the verifier (that was the v0.1 bug)")
	}
	if CodeChallengeS256("a") == CodeChallengeS256("b") {
		t.Fatal("different verifiers must give different challenges")
	}
}

func TestAuthURLForHasPKCE(t *testing.T) {
	p := &Provider{Name: "test", Issuer: "https://idp.example", ClientID: "c1", AuthURL: "https://idp.example/auth"}
	u := p.AuthURLFor("state-1", CodeChallengeS256("verifier-1"))
	if !strings.Contains(u, "code_challenge_method=S256") {
		t.Fatalf("auth URL must advertise S256, got %s", u)
	}
	if !strings.Contains(u, "code_challenge="+CodeChallengeS256("verifier-1")) {
		t.Fatalf("auth URL must carry the S256 challenge, got %s", u)
	}
	if !strings.Contains(u, "state=state-1") || !strings.Contains(u, "response_type=code") {
		t.Fatalf("auth URL missing state/response_type: %s", u)
	}
}

func TestSessionManagerTamperAndExpiry(t *testing.T) {
	sm := NewSessionManager("test-secret")
	tok := sm.Issue("usr-1", time.Hour)
	uid, ok := sm.Verify(tok)
	if !ok || uid != "usr-1" {
		t.Fatalf("valid session must verify, got %q %v", uid, ok)
	}
	// Tamper with the user id inside the token.
	raw, _ := base64.RawURLEncoding.DecodeString(tok)
	tampered := base64.RawURLEncoding.EncodeToString([]byte(strings.Replace(string(raw), "usr-1", "usr-2", 1)))
	if _, ok := sm.Verify(tampered); ok {
		t.Fatal("tampered session token must be rejected")
	}
	// Garbage.
	if _, ok := sm.Verify("!!!"); ok {
		t.Fatal("garbage session token must be rejected")
	}
	// Expired.
	expired := sm.Issue("usr-1", -time.Minute)
	if _, ok := sm.Verify(expired); ok {
		t.Fatal("expired session token must be rejected")
	}
	// A different secret must not verify tokens from this manager.
	other := NewSessionManager("different-secret")
	if _, ok := other.Verify(tok); ok {
		t.Fatal("token from another session secret must be rejected")
	}
	// User IDs containing a separator must not confuse parsing: issue
	// for "a|b" and verify it returns exactly that id or rejects it —
	// it must never return a different user.
	weird := sm.Issue("a|b", time.Hour)
	uid, ok = sm.Verify(weird)
	if ok && uid != "a|b" {
		t.Fatalf("separator in user id must not confuse identity: got %q", uid)
	}
}

func TestRequireRoleMatrix(t *testing.T) {
	roles := []store.Role{store.RoleTenantAdmin, store.RoleSecOps, store.RoleTeamAdmin, store.RoleAgentOwner, store.RoleUser, store.RoleAuditor}
	// Each role is allowed only for its own entry; no role is a superuser.
	for _, r := range roles {
		u := &store.User{Role: r}
		if !RequireRole(u, r) {
			t.Fatalf("role %s must be allowed for itself", r)
		}
		if RequireRole(u, roles...) && len(roles) > 1 {
			// RequireRole with the full set allows everyone — that is
			// by design; the check is that a single other role denies.
		}
		for _, other := range roles {
			if other == r {
				continue
			}
			if RequireRole(u, other) {
				t.Fatalf("role %s must not be allowed as %s", r, other)
			}
		}
	}
	if RequireRole(nil, store.RoleTenantAdmin) {
		t.Fatal("nil user must never pass a role check")
	}
}

var _ = fmt.Sprint
