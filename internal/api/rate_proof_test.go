package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tohyongcheng/agentic-identity-platform/internal/proof"
)

func TestExchangeRateLimitReturns429(t *testing.T) {
	_, db, client, base := e2eServer(t)
	if code, _ := e2ePost(t, client, base+"/auth/dev-login", map[string]any{"email": "admin@acme.example"}); code != 200 {
		t.Fatalf("login: %d", code)
	}
	// Tighten the agent ceiling to 2/min, burst 2.
	db.Policies["pol"].RateLimitPerMinute = 2
	db.Policies["pol"].RateLimitBurst = 2
	for i := 0; i < 2; i++ {
		if code, body := e2ePost(t, client, base+"/v1/exchange", map[string]any{"grant_id": "grt-local", "audience": "127.0.0.1", "tool": "http.fetch", "session_id": "ses"}); code != 200 {
			t.Fatalf("exchange %d: %d %s", i, code, body)
		}
	}
	resp, err := client.Post(base+"/v1/exchange", "application/json", strings.NewReader(`{"grant_id":"grt-local","audience":"127.0.0.1","tool":"http.fetch","session_id":"ses"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 429 {
		t.Fatalf("3rd exchange in the minute must be 429, got %d", resp.StatusCode)
	}
	if resp.Header.Get("Retry-After") == "" {
		t.Fatal("429 must carry a Retry-After header")
	}
}

func TestGatewayCallDestinationRateLimit(t *testing.T) {
	_, db, client, base := e2eServer(t)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}))
	defer up.Close()
	if code, _ := e2ePost(t, client, base+"/auth/dev-login", map[string]any{"email": "admin@acme.example"}); code != 200 {
		t.Fatalf("login: %d", code)
	}
	db.Policies["pol"].RateLimitPerDestinationPerMin = 1
	db.Policies["pol"].RateLimitBurst = 1
	call := map[string]any{"grant_id": "grt-local", "audience": "127.0.0.1", "method": "GET", "url": up.URL + "/x", "tool": "http.fetch", "session_id": "ses"}
	if code, body := e2ePost(t, client, base+"/v1/gateway/call", call); code != 200 {
		t.Fatalf("first gateway call: %d %s", code, body)
	}
	if code, _ := e2ePost(t, client, base+"/v1/gateway/call", call); code != 429 {
		t.Fatalf("second gateway call to the same destination must be 429, got %d", code)
	}
}

func TestGatewayCallWithDPoPProof(t *testing.T) {
	srv, _, client, base := e2eServer(t)
	d, err := proof.NewDPoP()
	if err != nil {
		t.Fatal(err)
	}
	// The broker issues the proof; the gateway verifies it before
	// injecting the token (same keypair in-process).
	srv.Broker.ProofIssuer = d
	var upstreamAuth string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamAuth = r.Header.Get("Authorization")
		fmt.Fprintf(w, `{"echo": "%s"}`, strings.TrimPrefix(upstreamAuth, "Bearer "))
	}))
	defer up.Close()
	if code, _ := e2ePost(t, client, base+"/auth/dev-login", map[string]any{"email": "admin@acme.example"}); code != 200 {
		t.Fatalf("login: %d", code)
	}
	code, body := e2ePost(t, client, base+"/v1/gateway/call", map[string]any{
		"grant_id": "grt-local", "audience": "127.0.0.1", "method": "GET",
		"url": up.URL + "/x", "tool": "http.fetch", "session_id": "ses",
		"placeholder": "oa_cred_demo_xxx",
	})
	if code != 200 {
		t.Fatalf("gateway call with DPoP proof: %d %s", code, body)
	}
	if !strings.HasPrefix(upstreamAuth, "Bearer demo_at_") {
		t.Fatalf("upstream must receive the minted token, got %q", upstreamAuth)
	}
	if !strings.Contains(body, "oa_cred_demo_xxx") {
		t.Fatalf("response must redact the token to the placeholder, got %q", body)
	}
	if strings.Contains(body, strings.TrimPrefix(upstreamAuth, "Bearer ")) {
		t.Fatal("response leaked the real token")
	}
}

func TestExceptionTokenEndpoints(t *testing.T) {
	_, db, client, base := e2eServer(t)
	if code, _ := e2ePost(t, client, base+"/auth/dev-login", map[string]any{"email": "admin@acme.example"}); code != 200 {
		t.Fatalf("login: %d", code)
	}
	// Mint: scopes narrowed to the grant, justification required.
	code, body := e2ePost(t, client, base+"/v1/tokens/exception", map[string]any{
		"agent_id": "agt", "session_id": "ses", "grant_id": "grt-local",
		"audience": "127.0.0.1", "scopes": []string{"repo:read"},
		"justification": "gh CLI cannot proxy",
	})
	if code != 200 {
		t.Fatalf("mint exception: %d %s", code, body)
	}
	var minted struct {
		ExceptionID string `json:"exception_id"`
		Token       string `json:"token"`
		DPoPBound   bool   `json:"dpop_bound"`
	}
	if err := json.Unmarshal([]byte(body), &minted); err != nil || minted.Token == "" || minted.ExceptionID == "" {
		t.Fatalf("mint must return a token and an exception id: %s", body)
	}
	if minted.DPoPBound {
		t.Fatal("no public key supplied, so the exception must not be DPoP-bound")
	}
	// The token value must not appear in the stored record: list
	// the agent's exceptions and check the token is absent.
	code, body = e2eGet(t, client, base+"/v1/tokens/exceptions?agent_id=agt")
	if code != 200 || !strings.Contains(body, minted.ExceptionID) {
		t.Fatalf("list exceptions: %d %s", code, body)
	}
	if strings.Contains(body, minted.Token) {
		t.Fatal("exception list leaked the token value")
	}
	// Over-broad scopes are refused.
	if code, _ := e2ePost(t, client, base+"/v1/tokens/exception", map[string]any{
		"agent_id": "agt", "session_id": "ses", "grant_id": "grt-local",
		"audience": "127.0.0.1", "scopes": []string{"repo:write"},
		"justification": "x",
	}); code != 400 {
		t.Fatalf("over-broad exception scopes must be 400, got %d", code)
	}
	// Revoke, then revoke again (idempotent-ish: already revoked).
	code, _ = e2ePost(t, client, base+"/v1/tokens/exceptions/"+minted.ExceptionID+"/revoke", map[string]any{})
	if code != 200 {
		t.Fatalf("revoke exception: %d", code)
	}
	if exc, _ := db.TokenException(minted.ExceptionID); !exc.Revoked {
		t.Fatal("exception must be revoked")
	}
	// Cross-tenant: the other tenant's admin sees nothing.
	if code, _ := e2ePost(t, client, base+"/auth/dev-login", map[string]any{"email": "admin@other.example"}); code != 200 {
		t.Fatalf("login tnt2: %d", code)
	}
	code, body = e2eGet(t, client, base+"/v1/tokens/exceptions")
	if code != 200 || !strings.Contains(body, `"exceptions":[]`) {
		t.Fatalf("cross-tenant exception list must be empty: %d %s", code, body)
	}
}

func TestExceptionProofVerificationEndpoint(t *testing.T) {
	_, _, client, base := e2eServer(t)
	if code, _ := e2ePost(t, client, base+"/auth/dev-login", map[string]any{"email": "admin@acme.example"}); code != 200 {
		t.Fatalf("login: %d", code)
	}
	d, _ := proof.NewDPoP()
	jwk, _ := d.PublicKey()
	code, body := e2ePost(t, client, base+"/v1/tokens/exception", map[string]any{
		"agent_id": "agt", "session_id": "ses", "grant_id": "grt-local",
		"audience": "127.0.0.1", "scopes": []string{"repo:read"},
		"justification": "gh CLI with DPoP", "public_key_x": jwk["x"],
	})
	if code != 200 {
		t.Fatalf("mint DPoP exception: %d %s", code, body)
	}
	var minted struct {
		ExceptionID string `json:"exception_id"`
	}
	_ = json.Unmarshal([]byte(body), &minted)
	pt, _ := d.Issue(proof.Claims{Method: "GET", URL: "https://api.github.com/repos"})
	code, body = e2ePost(t, client, base+"/v1/tokens/exceptions/"+minted.ExceptionID+"/verify-proof", map[string]any{
		"proof_token": pt, "method": "GET", "url": "https://api.github.com/repos",
	})
	if code != 200 || !strings.Contains(body, `"verified":true`) {
		t.Fatalf("valid exception proof must verify: %d %s", code, body)
	}
	pt2, _ := d.Issue(proof.Claims{Method: "GET", URL: "https://api.github.com/repos"})
	code, _ = e2ePost(t, client, base+"/v1/tokens/exceptions/"+minted.ExceptionID+"/verify-proof", map[string]any{
		"proof_token": pt2, "method": "POST", "url": "https://api.github.com/repos",
	})
	if code != 403 {
		t.Fatalf("proof for GET must not verify a POST: %d", code)
	}
}

func TestRateLimitStatusEndpoint(t *testing.T) {
	_, _, client, base := e2eServer(t)
	if code, _ := e2ePost(t, client, base+"/auth/dev-login", map[string]any{"email": "admin@acme.example"}); code != 200 {
		t.Fatalf("login: %d", code)
	}
	code, body := e2eGet(t, client, base+"/v1/rate-limits?agent_id=agt&grant_id=grt-local&destination=127.0.0.1")
	if code != 200 || !strings.Contains(body, `"remaining"`) {
		t.Fatalf("rate-limit status: %d %s", code, body)
	}
	// A plain user may not read rate-limit status.
	if code, _ := e2ePost(t, client, base+"/auth/dev-login", map[string]any{"email": "user1@acme.example"}); code != 200 {
		t.Fatalf("login user: %d", code)
	}
	if code, _ := e2eGet(t, client, base+"/v1/rate-limits?agent_id=agt"); code != 403 {
		t.Fatalf("user must not read rate-limit status, got %d", code)
	}
}
