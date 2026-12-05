package oauthproviders

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// tokenServer returns a fake OAuth token endpoint. mode controls what
// it returns: "ok" (access + refresh), "no-refresh", "error".
func tokenServer(t *testing.T, mode string, seen *url.Values) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		*seen = r.PostForm
		w.Header().Set("Content-Type", "application/json")
		switch mode {
		case "error":
			w.WriteHeader(400)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid_grant"})
		case "no-refresh":
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at-1", "expires_in": 3600})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "at-real-123", "refresh_token": "rt-real-456",
				"expires_in": 3600, "token_type": "Bearer",
			})
		}
	}))
}

func TestMintGitHubRefreshGrant(t *testing.T) {
	var seen url.Values
	srv := tokenServer(t, "ok", &seen)
	defer srv.Close()
	p := NewGitHub("cid", "csecret", "http://localhost:8080/auth/oauth/callback")
	p.TokenURL = srv.URL
	token, exp, err := p.Mint("rt-old", []string{"repo:read"}, "api.github.com")
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	if token != "at-real-123" || exp != 3600 {
		t.Fatalf("mint result: %q %d", token, exp)
	}
	if seen.Get("grant_type") != "refresh_token" || seen.Get("refresh_token") != "rt-old" {
		t.Fatalf("refresh grant form wrong: %v", seen)
	}
	// The refresh token must never appear in the returned token.
	if strings.Contains(token, "rt-old") {
		t.Fatal("minted token must not contain the refresh token")
	}
}

func TestMintGoogleAndSlack(t *testing.T) {
	for _, mk := range []struct {
		name string
		p    *Provider
	}{
		{"google", NewGoogle("cid", "csecret", "http://localhost/cb")},
		{"slack", NewSlack("cid", "csecret", "http://localhost/cb")},
	} {
		t.Run(mk.name, func(t *testing.T) {
			var seen url.Values
			srv := tokenServer(t, "ok", &seen)
			defer srv.Close()
			mk.p.TokenURL = srv.URL
			token, _, err := mk.p.Mint("rt-x", nil, "example.com")
			if err != nil || token == "" {
				t.Fatalf("mint %s: %v %q", mk.name, err, token)
			}
		})
	}
}

func TestMintErrors(t *testing.T) {
	p := NewGitHub("cid", "csecret", "http://localhost/cb")
	// No refresh token.
	if _, _, err := p.Mint("", nil, "api.github.com"); err == nil {
		t.Fatal("mint with empty refresh token must fail")
	}
	// Provider error response.
	var seen url.Values
	srv := tokenServer(t, "error", &seen)
	defer srv.Close()
	p.TokenURL = srv.URL
	if _, _, err := p.Mint("rt-bad", nil, "api.github.com"); err == nil || !strings.Contains(err.Error(), "invalid_grant") {
		t.Fatalf("provider error must surface, got %v", err)
	}
	// No client credentials.
	p2 := NewGitHub("", "", "http://localhost/cb")
	p2.TokenURL = srv.URL
	if _, _, err := p2.Mint("rt-x", nil, "api.github.com"); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Fatalf("unconfigured provider must fail, got %v", err)
	}
}

func TestExchangeCode(t *testing.T) {
	var seen url.Values
	srv := tokenServer(t, "ok", &seen)
	defer srv.Close()
	p := NewGitHub("cid", "csecret", "http://localhost:8080/auth/oauth/callback")
	p.TokenURL = srv.URL
	rt, err := p.ExchangeCode("code-1", "verifier-1")
	if err != nil || rt != "rt-real-456" {
		t.Fatalf("exchange code: %q %v", rt, err)
	}
	if seen.Get("grant_type") != "authorization_code" || seen.Get("code_verifier") != "verifier-1" {
		t.Fatalf("code exchange form wrong: %v", seen)
	}
	// No refresh token in the response (e.g. Google re-auth).
	srv2 := tokenServer(t, "no-refresh", &seen)
	defer srv2.Close()
	p.TokenURL = srv2.URL
	if _, err := p.ExchangeCode("code-2", "v"); err == nil {
		t.Fatal("exchange with no refresh_token must fail with a helpful error")
	}
	// Missing code.
	if _, err := p.ExchangeCode("", "v"); err == nil {
		t.Fatal("empty code must fail")
	}
}

func TestAuthURLFor(t *testing.T) {
	p := NewGoogle("cid", "csecret", "http://localhost:8080/auth/oauth/callback")
	u := p.AuthURLFor("st-1", "ch-1", nil)
	parsed, err := url.Parse(u)
	if err != nil {
		t.Fatalf("auth url parse: %v", err)
	}
	q := parsed.Query()
	if q.Get("client_id") != "cid" || q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" {
		t.Fatalf("google auth url missing PKCE/client: %s", u)
	}
	if q.Get("access_type") != "offline" || q.Get("prompt") != "consent" {
		t.Fatalf("google auth url must request offline access for a refresh token: %s", u)
	}
	if strings.Contains(u, "csecret") {
		t.Fatal("auth URL must never contain the client secret")
	}
	gh := NewGitHub("cid", "csecret", "http://localhost/cb")
	if !strings.Contains(gh.AuthURLFor("s", "c", []string{"repo:read"}), "repo%3Aread") && !strings.Contains(gh.AuthURLFor("s", "c", []string{"repo:read"}), "repo:read") {
		t.Fatal("github auth url must carry the requested scope")
	}
}
