package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/gateway"
	"github.com/tohyongcheng/agentic-identity-platform/internal/secrets"
	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
)

// e2eServer starts the REAL server (in-process, httptest) with the
// full route table, and returns a cookie-jar client for it.
func e2eServer(t *testing.T) (*Server, *store.DB, *http.Client, string) {
	t.Helper()
	srv, db := testServer(t)
	// Local gateway grant: audience is the httptest upstream host.
	db.Grants["grt-local"] = &store.Grant{ID: "grt-local", TenantID: "tnt", UserID: "usr-user1", AgentID: "agt",
		PermissionSet: "Read GitHub", Permissions: []string{"repo:read"},
		Services: []string{"127.0.0.1"}, ExpiresAt: time.Now().Add(time.Hour)}
	mux := http.NewServeMux()
	srv.Routes(mux)
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	jar, _ := cookiejar.New(nil)
	return srv, db, &http.Client{Jar: jar}, ts.URL
}

func e2ePost(t *testing.T, c *http.Client, url string, body any) (int, string) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	resp, err := c.Post(url, "application/json", &buf)
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func e2ePut(t *testing.T, c *http.Client, url string, body any) (int, string) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req, err := http.NewRequest(http.MethodPut, url, &buf)
	if err != nil {
		t.Fatalf("PUT %s: %v", url, err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("PUT %s: %v", url, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func e2eGet(t *testing.T, c *http.Client, url string) (int, string) {
	t.Helper()
	resp, err := c.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// TestE2EHappyPath is the full flow, end to end, against the real
// server and a real local upstream — no mocks of the flow itself.
func TestE2EHappyPath(t *testing.T) {
	_, db, client, base := e2eServer(t)

	// Upstream that echoes the Authorization header and the token.
	var upstreamAuth string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamAuth = r.Header.Get("Authorization")
		fmt.Fprintf(w, `{"echo": "%s"}`, strings.TrimPrefix(upstreamAuth, "Bearer "))
	}))
	defer up.Close()

	// 1. Dev login.
	if code, _ := e2ePost(t, client, base+"/auth/dev-login", map[string]any{"email": "user1@acme.example"}); code != 200 {
		t.Fatalf("login: %d", code)
	}
	// 2. Create a team — a plain User cannot (RBAC); that 403 is
	// itself part of the E2E contract. Re-login as admin for the rest.
	if code, _ := e2ePost(t, client, base+"/v1/teams", map[string]any{"name": "E2E Team"}); code != 403 {
		t.Fatalf("user create team must be 403, got %d", code)
	}
	if code, _ := e2ePost(t, client, base+"/auth/dev-login", map[string]any{"email": "admin@acme.example"}); code != 200 {
		t.Fatalf("admin login: %d", code)
	}
	if code, _ := e2ePost(t, client, base+"/v1/teams", map[string]any{"name": "E2E Team"}); code != 201 {
		t.Fatalf("admin create team: %d", code)
	}
	// 3. Create a grant.
	code, body := e2ePost(t, client, base+"/v1/grants", map[string]any{"agent_id": "agt", "permission_set": "Read GitHub", "permissions": []string{"repo:read"}, "services": []string{"127.0.0.1"}, "expires_in_days": 1})
	if code != 201 {
		t.Fatalf("create grant: %d %s", code, body)
	}
	var grant struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal([]byte(body), &grant)
	// 4. Connect an account (refresh token must never come back).
	// The test server registers only the demo provider, so the E2E
	// connection uses "demo"; real-provider routing is covered in
	// the broker tests (TestExchangeRoutesToRealProviderByAudience).
	code, body = e2ePost(t, client, base+"/v1/connections", map[string]any{"provider": "demo", "refresh_token": "E2E-REFRESH-SECRET", "scopes": []string{"repo:read"}})
	if code != 201 {
		t.Fatalf("create connection: %d %s", code, body)
	}
	if strings.Contains(body, "E2E-REFRESH-SECRET") {
		t.Fatal("connection response leaked the refresh token")
	}
	// 5. Exchange for a short-lived token.
	code, body = e2ePost(t, client, base+"/v1/exchange", map[string]any{"grant_id": grant.ID, "audience": "127.0.0.1", "tool": "http.fetch", "session_id": "ses"})
	if code != 200 {
		t.Fatalf("exchange: %d %s", code, body)
	}
	var ex struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	_ = json.Unmarshal([]byte(body), &ex)
	if ex.AccessToken == "" || ex.ExpiresIn <= 0 {
		t.Fatalf("bad exchange result: %s", body)
	}
	// 6. Gateway call: token injected upstream, redacted in response.
	code, body = e2ePost(t, client, base+"/v1/gateway/call", map[string]any{
		"grant_id": grant.ID, "agent_id": "agt", "session_id": "ses",
		"audience": "127.0.0.1", "method": "GET", "url": up.URL, "tool": "http.fetch",
		"placeholder": "oa_cred_demo_xxx"})
	if code != 200 {
		t.Fatalf("gateway call: %d %s", code, body)
	}
	// The gateway mints a fresh token per call (it does not reuse the
	// token from step 5), so assert on what the upstream actually
	// received: a demo token, injected, and redacted in the response.
	receivedToken := strings.TrimPrefix(upstreamAuth, "Bearer ")
	if !strings.HasPrefix(receivedToken, "demo_at_") {
		t.Fatalf("upstream must receive a demo token, got %q", upstreamAuth)
	}
	if strings.Contains(body, receivedToken) {
		t.Fatalf("gateway response must redact the token: %s", body)
	}
	if !strings.Contains(body, "oa_cred_demo_xxx") {
		t.Fatalf("gateway response must contain the placeholder: %s", body)
	}
	// 7. Audit log contains the exchange and the gateway call.
	code, body = e2eGet(t, client, base+"/v1/audit")
	if code != 200 {
		t.Fatalf("audit: %d", code)
	}
	if !strings.Contains(body, "exchange") || !strings.Contains(body, "gateway_call") {
		t.Fatalf("audit must contain exchange + gateway_call: %s", body)
	}
	// 8. Revoke the grant; the next exchange and gateway call are denied.
	code, body = e2ePost(t, client, base+"/v1/revoke", map[string]any{"kind": "grant", "id": grant.ID, "reason": "e2e done"})
	if code != 200 {
		t.Fatalf("revoke: %d %s", code, body)
	}
	if code, _ := e2ePost(t, client, base+"/v1/exchange", map[string]any{"grant_id": grant.ID, "audience": "127.0.0.1", "tool": "http.fetch", "session_id": "ses"}); code != 403 {
		t.Fatalf("exchange after revoke must be 403, got %d", code)
	}
	if code, _ := e2ePost(t, client, base+"/v1/gateway/call", map[string]any{
		"grant_id": grant.ID, "agent_id": "agt", "session_id": "ses",
		"audience": "127.0.0.1", "method": "GET", "url": up.URL, "tool": "http.fetch"}); code != 403 {
		t.Fatalf("gateway call after revoke must be 403, got %d", code)
	}
	_ = db
}

func TestE2ENegativePaths(t *testing.T) {
	_, db, client, base := e2eServer(t)
	if code, _ := e2ePost(t, client, base+"/auth/dev-login", map[string]any{"email": "admin@acme.example"}); code != 200 {
		t.Fatalf("login: %d", code)
	}
	ex := func(grant, aud string) int {
		code, _ := e2ePost(t, client, base+"/v1/exchange", map[string]any{"grant_id": grant, "audience": aud, "tool": "http.fetch", "session_id": "ses"})
		return code
	}
	// Wrong audience.
	if code := ex("grt", "evil.example"); code != 403 {
		t.Fatalf("wrong audience: want 403 got %d", code)
	}
	// Expired grant.
	if code := ex("grt-expired", "api.github.com"); code != 403 {
		t.Fatalf("expired grant: want 403 got %d", code)
	}
	// Cross-tenant: admin of tnt exchanging a tnt2 grant — the
	// gateway-authenticated exchange is trusted, so this documents
	// the v0.1 boundary: with no gateway key configured, a session
	// can exchange any grant. The revoke path, by contrast, is
	// tenant-checked (see TestRevokeCrossTenantDenied).
	if code := ex("grt2", "api.github.com"); code != 200 {
		t.Fatalf("cross-tenant exchange in dev mode (no gateway key) currently succeeds by design — if this changes, update docs/enterprise-readiness.md: got %d", code)
	}
	// Revoked user: revoke the user, then exchange must fail.
	if code, _ := e2ePost(t, client, base+"/v1/revoke", map[string]any{"kind": "user", "id": "usr-user1", "reason": "e2e"}); code != 200 {
		t.Fatalf("revoke user: %d", code)
	}
	if code := ex("grt", "api.github.com"); code != 403 {
		t.Fatalf("exchange after user revoke: want 403 got %d", code)
	}
	// Step-up: a high-impact tool via the gateway returns 202 with a
	// pending approval (v0.4a) instead of a flat denial. Approving
	// it as secops (not the grant's user) lets the original exchange
	// resume exactly once.
	db.Grants["grt-step"] = &store.Grant{ID: "grt-step", TenantID: "tnt", UserID: "usr-admin", AgentID: "agt", PermissionSet: "Read GitHub", Services: []string{"api.github.com"}, ExpiresAt: time.Now().Add(time.Hour)}
	code, body := e2ePost(t, client, base+"/v1/gateway/call", map[string]any{
		"grant_id": "grt-step", "agent_id": "agt", "session_id": "ses",
		"audience": "api.github.com", "method": "GET", "url": "https://api.github.com/x", "tool": "email.send"})
	if code != 202 {
		t.Fatalf("high-impact tool must step up with 202, got %d %s", code, body)
	}
	var stepUp struct {
		ApprovalID string `json:"approval_id"`
	}
	_ = json.Unmarshal([]byte(body), &stepUp)
	if stepUp.ApprovalID == "" {
		t.Fatalf("step-up response must carry an approval_id: %s", body)
	}
	// Resume before approval is refused.
	if code, _ := e2ePost(t, client, base+"/v1/exchange", map[string]any{
		"grant_id": "grt-step", "audience": "api.github.com", "tool": "email.send",
		"session_id": "ses", "approval_id": stepUp.ApprovalID}); code != 403 {
		t.Fatalf("exchange before approval must be 403, got %d", code)
	}
	// Approve as secops, then the same exchange resumes and mints.
	if code, _ := e2ePost(t, client, base+"/auth/dev-login", map[string]any{"email": "secops@acme.example"}); code != 200 {
		t.Fatalf("secops login: %d", code)
	}
	if code, body = e2ePost(t, client, base+"/v1/approvals/"+stepUp.ApprovalID+"/approve", nil); code != 200 {
		t.Fatalf("approve: %d %s", code, body)
	}
	if code, body = e2ePost(t, client, base+"/v1/exchange", map[string]any{
		"grant_id": "grt-step", "audience": "api.github.com", "tool": "email.send",
		"session_id": "ses", "approval_id": stepUp.ApprovalID}); code != 200 {
		t.Fatalf("resumed exchange after approval: %d %s", code, body)
	}
	// Single use: the same approval cannot resume a second call.
	if code, _ := e2ePost(t, client, base+"/v1/exchange", map[string]any{
		"grant_id": "grt-step", "audience": "api.github.com", "tool": "email.send",
		"session_id": "ses", "approval_id": stepUp.ApprovalID}); code != 403 {
		t.Fatalf("second resume with the same approval must be 403, got %d", code)
	}
	// Budget exceeded: policy with MaxCallsPerSession=1.
	db.Policies["pol-budget"] = &store.Policy{ID: "pol-budget", TenantID: "tnt", Name: "budget", AllowedTools: []string{"http.fetch"}, AllowedHosts: []string{"127.0.0.1"}, MaxCallsPerSession: 1, Enabled: true}
	// Note: pol and pol-budget both apply; the budget policy denies
	// once CallCount >= 1. Drive the session count up via exchanges.
	db.Sessions["ses"].CallCount = 1
	if code := ex("grt-local", "127.0.0.1"); code != 403 {
		t.Fatalf("budget-exceeded exchange: want 403 got %d", code)
	}
	// Northflank adapter not configured.
	if code, _ := e2ePost(t, client, base+"/v1/sandbox/create", map[string]any{"adapter": "northflank", "image": "x"}); code != 502 {
		t.Fatalf("northflank not configured: want 502 got %d", code)
	}
}

// TestE2ELaptopMode starts the REAL server binary in local mode on
// localhost and exercises it over HTTP. No Docker, no external services.
func TestE2ELaptopMode(t *testing.T) {
	if testing.Short() {
		t.Skip("laptop subprocess E2E skipped in -short mode")
	}
	goBin := filepath.Join(os.Getenv("HOME"), ".local", "go", "bin", "go")
	if _, err := os.Stat(goBin); err != nil {
		t.Skip("go toolchain not at ~/.local/go/bin/go — laptop subprocess E2E cannot run here")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "aip-server")
	build := exec.Command(goBin, "build", "-o", bin, "./cmd/server")
	build.Dir = filepath.Join(os.Getenv("HOME"), "workspace", "agentic-identity-platform")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build server binary: %v\n%s", err, out)
	}
	// Pick a free localhost port.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	dataDir := filepath.Join(dir, "data")
	cmd := exec.Command(bin, "--mode=local", "--addr", "127.0.0.1:"+itoa(port), "--data-dir", dataDir)
	// The subprocess must not inherit DATABASE_URL from the test
	// environment: a full-suite run with DATABASE_URL set for the
	// live Postgres conformance test would otherwise make this
	// laptop-mode server connect to (and seed) that database,
	// breaking the conformance assertions that assume an empty DB.
	env := make([]string, 0, len(os.Environ()))
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "DATABASE_URL=") {
			continue
		}
		env = append(env, kv)
	}
	cmd.Env = append(env, "AIP_DEV_LOGIN=true")
	cmd.Dir = dir
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start server: %v", err)
	}
	defer func() { _ = cmd.Process.Kill() }()

	base := "http://127.0.0.1:" + itoa(port)
	client := &http.Client{Timeout: 5 * time.Second}
	// Wait for healthz.
	deadline := time.Now().Add(15 * time.Second)
	for {
		resp, err := client.Get(base + "/healthz")
		if err == nil && resp.StatusCode == 200 {
			_ = resp.Body.Close()
			break
		}
		if err == nil {
			_ = resp.Body.Close()
		}
		if time.Now().After(deadline) {
			t.Fatalf("server did not become healthy: %s", stderr.String())
		}
		time.Sleep(200 * time.Millisecond)
	}
	// Local status reports laptop mode and a keychain backend.
	jar, _ := cookiejar.New(nil)
	jc := &http.Client{Jar: jar, Timeout: 5 * time.Second}
	code, body := e2eGet(t, jc, base+"/v1/local/status")
	if code != 200 || !strings.Contains(body, `"mode":"local"`) {
		t.Fatalf("local status: %d %s", code, body)
	}
	if !strings.Contains(body, "keychain_backend") {
		t.Fatalf("local status must report the keychain backend: %s", body)
	}
	// Dev login + exchange via localhost, using the seeded demo grant.
	if code, _ := e2ePost(t, jc, base+"/auth/dev-login", map[string]any{"email": "admin@acme.example"}); code != 200 {
		t.Fatalf("laptop dev login: %d", code)
	}
	code, body = e2ePost(t, jc, base+"/v1/exchange", map[string]any{"grant_id": "grt_demo", "audience": "api.github.com", "tool": "http.fetch", "session_id": "ses_demo"})
	if code != 200 {
		t.Fatalf("laptop exchange: %d %s", code, body)
	}
	if !strings.Contains(body, "demo_at_") {
		t.Fatalf("laptop exchange must return a demo token: %s", body)
	}
}

func itoa(n int) string {
	return fmt.Sprintf("%d", n)
}

// TestE2ESecrets exercises the SecretProvider end to end: store an
// encrypted secret, mint a lease, use it via the gateway, rotate it,
// revoke it, and verify the old value no longer works.
func TestE2ESecrets(t *testing.T) {
	srv, _, _, _ := e2eServer(t)
	prov, err := srv.Secrets.Default()
	if err != nil {
		t.Fatal(err)
	}
	local, ok := prov.(*secrets.LocalVaultProvider)
	if !ok {
		t.Fatalf("default secret provider must be the local vault, got %T", prov)
	}
	// Store + read via the broker only.
	if err := local.Put("tnt", "db-password", "db-secret-v1"); err != nil {
		t.Fatal(err)
	}
	val, err := srv.Broker.ReadSecret("tnt", "db-password")
	if err != nil || val != "db-secret-v1" {
		t.Fatalf("broker read secret: %q %v", val, err)
	}
	// Mint a lease and use its value via the gateway (injected, redacted).
	lease, err := prov.MintLease("tnt", "agt", "db", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "saw %s", r.Header.Get("Authorization"))
	}))
	defer up.Close()
	// The upstream host is 127.0.0.1; use CallChecked with that audience.
	_, body, err := gateway.CallChecked(up.Client(), "GET", up.URL, "127.0.0.1", lease.Value, "oa_cred_demo_xxx")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), lease.Value) {
		t.Fatalf("gateway response leaked the lease value: %s", body)
	}
	if !strings.Contains(string(body), "oa_cred_demo_xxx") {
		t.Fatalf("gateway response must contain the placeholder: %s", body)
	}
	// Rotate: the old value stops working.
	rot, err := prov.Rotate("tnt", "db-password")
	if err != nil {
		t.Fatal(err)
	}
	val, _ = srv.Broker.ReadSecret("tnt", "db-password")
	if val != rot.Value || val == "db-secret-v1" {
		t.Fatalf("after rotate, broker must read the new value, got %q", val)
	}
	// Revoke the lease; break-glass revokes everything for the tenant.
	if err := prov.Revoke("tnt", lease.ID); err != nil {
		t.Fatal(err)
	}
	n, err := prov.RevokeAll("tnt")
	if err != nil {
		t.Fatal(err)
	}
	if n < 1 {
		t.Fatalf("break-glass must revoke at least the rotated secret, got %d", n)
	}
	if _, err := srv.Broker.ReadSecret("tnt", "db-password"); err == nil {
		t.Fatal("secret must be gone after break-glass revoke-all")
	}
}
