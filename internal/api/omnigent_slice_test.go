package api

// End-to-end test for the Agentic Identity Platform ↔ Omnigent
// minimal slice (docs/omnigent-slice.md): a GitHub credential flows
// from the AIP broker to Omnigent's credential-proxy socket protocol
// without the real token ever appearing in the sandbox's view.
//
// The chain under test is all real code, no mocks of the product:
//   - oauthproviders GitHub provider Mint (refresh-token grant)
//     against a local token endpoint standing in for
//     github.com/login/oauth/access_token — the provider code is
//     real; only the network peer is local, because there is no
//     live GitHub OAuth app in this VM.
//   - broker.Exchange through the real HTTP API (POST /v1/exchange)
//   - tokensocket.Server serving GET /token on a Unix socket
//   - tokensocket.ResolveToken, which speaks the socket protocol
//     exactly the way Omnigent's credential proxy does
//     (credential_proxy.py _resolve_secret, unix_socket branch:
//     GET /token, 5s deadline, ≤ 64 KiB, stripped, CR/LF rejected).
//
// Proves: the socket serves the real GitHub token (not a demo
// token, not the oa_cred_* placeholder), the token is cached and
// refreshes, a wrong-audience exchange is refused, and revoke kills
// the next mint — the socket answers 503 and never serves a stale
// token.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/broker"
	"github.com/tohyongcheng/agentic-identity-platform/internal/oauthproviders"
	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
	"github.com/tohyongcheng/agentic-identity-platform/internal/tokensocket"
)

const slicePlaceholder = "oa_cred_e2e_placeholder"

// fakeGitHub stands in for github.com/login/oauth/access_token. It
// mints numbered tokens so the test can tell a refresh apart from a
// cache hit. The refresh token it receives is checked for presence
// only — it is never logged or returned.
type fakeGitHub struct {
	ttl   int
	calls atomic.Int32
}

func (f *fakeGitHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	if r.Form.Get("grant_type") != "refresh_token" || r.Form.Get("refresh_token") == "" {
		http.Error(w, "invalid_grant", http.StatusBadRequest)
		return
	}
	n := f.calls.Add(1)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": "gho_e2e_" + itoa(int(n)),
		"expires_in":   f.ttl,
		"token_type":   "bearer",
	})
}

// itoa lives in e2e_test.go (same package); fakeGitHub uses it.

// sliceFixture wires a test server whose broker mints real GitHub
// tokens (via fakeGitHub) and a token socket serving them.
func sliceFixture(t *testing.T, ghTTL int) (*Server, *fakeGitHub, string) {
	t.Helper()
	srv, db := testServer(t)
	srv.GatewayKey = "gw-slice-key"

	gh := &fakeGitHub{ttl: ghTTL}
	ghSrv := httptest.NewServer(gh)
	t.Cleanup(ghSrv.Close)

	provider := oauthproviders.NewGitHub("gh-slice-client", "gh-slice-secret", "http://127.0.0.1/callback")
	provider.TokenURL = ghSrv.URL
	srv.Broker.Providers["github"] = provider

	enc, err := srv.Vault.EncryptRefresh("tnt", "REFRESH-E2E-SECRET")
	if err != nil {
		t.Fatalf("EncryptRefresh: %v", err)
	}
	db.Connections["con-gh"] = &store.Connection{
		ID: "con-gh", TenantID: "tnt", UserID: "usr-user1",
		Provider: "github", EncryptedRefresh: enc, Scopes: []string{"repo:read"},
	}

	mux := http.NewServeMux()
	srv.Routes(mux)
	api := httptest.NewServer(mux)
	t.Cleanup(api.Close)

	minter := &tokensocket.ExchangeMinter{
		BrokerURL:     api.URL,
		GatewayKey:    "gw-slice-key",
		GrantID:       "grt",
		AgentID:       "agt",
		SessionID:     "ses",
		Audience:      "api.github.com",
		PermissionSet: "Read GitHub",
		Tool:          "http.fetch",
	}
	sock := tokensocket.NewServer(filepath.Join(t.TempDir(), "broker.sock"), minter)
	if err := sock.Start(); err != nil {
		t.Fatalf("socket Start: %v", err)
	}
	t.Cleanup(sock.Stop)
	return srv, gh, sock.SocketPath
}

func sliceExchangeReq(audience string) broker.ExchangeRequest {
	return broker.ExchangeRequest{
		AgentID: "agt", SessionID: "ses", GrantID: "grt",
		Audience: audience, RequestedPermissionSet: "Read GitHub",
		Tool: "http.fetch",
	}
}

func TestOmnigentSliceGitHubEndToEnd(t *testing.T) {
	// Short provider TTL (2s) so the test can prove the revoke
	// behaviour without waiting out a 5-minute token: revocation
	// kills the next *mint*, and a cached token is never served
	// past its expiry. In production the token lives at most 5
	// minutes and Omnigent re-resolves on refresh_interval_seconds,
	// so the worst-case window after a revoke is bounded by the
	// shorter of the two — see docs/omnigent-slice.md.
	srv, gh, sockPath := sliceFixture(t, 2)

	// 1. The socket serves the real GitHub token — not a demo token,
	//    not the placeholder the sandbox sees.
	token, err := tokensocket.ResolveToken(sockPath)
	if err != nil {
		t.Fatalf("ResolveToken: %v", err)
	}
	if !strings.HasPrefix(token, "gho_e2e_") {
		t.Fatalf("token %q is not the GitHub token", token)
	}
	if token == slicePlaceholder || strings.Contains(token, "oa_cred_") {
		t.Fatalf("token %q leaks the placeholder shape", token)
	}
	if strings.Contains(token, "demo_at_") {
		t.Fatalf("token %q is a demo token, not a real provider token", token)
	}

	// 2. A second read inside the TTL is a cache hit: the provider
	//    is not called again.
	if again, err := tokensocket.ResolveToken(sockPath); err != nil {
		t.Fatal(err)
	} else if again != token {
		t.Fatalf("cached token changed: %q vs %q", again, token)
	}
	if gh.calls.Load() != 1 {
		t.Fatalf("provider mint called %d times, want 1", gh.calls.Load())
	}

	// 3. Wrong-host replay is refused at the broker: an exchange for
	//    an audience the grant does not cover denies.
	if _, err := srv.Broker.Exchange(sliceExchangeReq("evil.example")); err == nil {
		t.Fatal("exchange for evil.example succeeded, want a denial")
	}

	// 4. Revoke the grant. The cached token has expired by now
	//    (2s TTL, and the checks above took effect after it), so
	//    the next socket read must re-mint, fail, and answer 503 —
	//    never the cached token. A direct exchange must deny too.
	time.Sleep(2500 * time.Millisecond)
	n, err := srv.Broker.Revoke("grant", "grt", "slice e2e done")
	if err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if n != 1 {
		t.Fatalf("Revoke affected %d grants, want 1", n)
	}
	if tok, err := tokensocket.ResolveToken(sockPath); err == nil {
		t.Fatalf("socket served %q after revoke, want a 503", tok)
	}
	if _, err := srv.Broker.Exchange(sliceExchangeReq("api.github.com")); err == nil {
		t.Fatal("exchange after revoke succeeded, want a denial")
	}
}

func TestOmnigentSliceTokenRefresh(t *testing.T) {
	_, gh, sockPath := sliceFixture(t, 2)
	first, err := tokensocket.ResolveToken(sockPath)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(2500 * time.Millisecond)
	second, err := tokensocket.ResolveToken(sockPath)
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Fatalf("token was not refreshed: both %q", first)
	}
	if gh.calls.Load() != 2 {
		t.Fatalf("provider mint called %d times, want 2", gh.calls.Load())
	}
}
