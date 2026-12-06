// Command aip is the platform CLI (v1.0 skeleton, spec §13). It speaks
// the versioned REST API over HTTP(S) — the same API the UI and the
// gateway use — so anything the CLI can do, an operator can also do
// with curl. No new API surface is introduced for the CLI.
//
// Auth: `aip login --email <user>` calls POST /auth/dev-login (only
// when AIP_DEV_LOGIN is enabled on the server) and stores the session
// cookie in ~/.aip/session.json (0600). Credential-minting commands
// (exchange, mint) additionally send X-AIP-Gateway-Key when
// AIP_GATEWAY_KEY is set, matching the server's gatewayAuthStrict.
//
// Config: AIP_SERVER_URL (default http://localhost:8080),
// AIP_GATEWAY_KEY, AIP_SESSION_FILE (default ~/.aip/session.json),
// AIP_TLS_INSECURE=true skips TLS verification — dev only, for a
// server running a self-signed cert (see docs/tls.md); never use it
// against a server you do not control.
package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "aip:", err)
		os.Exit(1)
	}
}

type client struct {
	base string
	key  string
	http *http.Client
}

func newClient() (*client, error) {
	base := env("AIP_SERVER_URL", "http://localhost:8080")
	base = strings.TrimRight(base, "/")
	jar, _ := cookiejar.New(nil)
	transport := &http.Transport{}
	if os.Getenv("AIP_TLS_INSECURE") == "true" {
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // dev only, see package doc
	}
	c := &client{base: base, key: os.Getenv("AIP_GATEWAY_KEY"), http: &http.Client{Jar: jar, Transport: transport}}
	// Restore a saved session cookie, if any.
	if f := sessionFile(); f != "" {
		if b, err := os.ReadFile(f); err == nil {
			var saved struct {
				Cookie *http.Cookie `json:"cookie"`
			}
			if json.Unmarshal(b, &saved) == nil && saved.Cookie != nil {
				if u, err := url.Parse(base); err == nil {
					c.http.Jar.SetCookies(u, []*http.Cookie{saved.Cookie})
				}
			}
		}
	}
	return c, nil
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func sessionFile() string {
	if f := os.Getenv("AIP_SESSION_FILE"); f != "" {
		return f
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".aip", "session.json")
}

// do performs one API call. body, when non-nil, is JSON-encoded.
// idemKey, when non-empty, is sent as Idempotency-Key (v1.0).
func (c *client) do(method, path string, body any, idemKey string) (int, []byte, error) {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.base+path, rdr)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.key != "" {
		req.Header.Set("X-AIP-Gateway-Key", c.key)
	}
	if idemKey != "" {
		req.Header.Set("Idempotency-Key", idemKey)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return resp.StatusCode, b, err
}

// printJSON pretty-prints a JSON response body, or the raw body when
// it is not JSON.
func printJSON(status int, body []byte) error {
	var v any
	if err := json.Unmarshal(body, &v); err != nil {
		fmt.Printf("HTTP %d\n%s\n", status, body)
		return nil
	}
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	fmt.Printf("HTTP %d\n%s\n", status, out)
	return nil
}

func run(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: aip <login|health|exchange|mint|revoke|list|get-session> [flags]")
	}
	c, err := newClient()
	if err != nil {
		return err
	}
	switch args[0] {
	case "login":
		return cmdLogin(c, args[1:])
	case "health":
		status, body, err := c.do("GET", "/healthz", nil, "")
		if err != nil {
			return err
		}
		// Health must fail loudly on any non-200: docker-compose.yml
		// uses `aip health` as the api service's healthcheck, and a
		// healthcheck that exits 0 on a 500 is no healthcheck at all.
		if status != http.StatusOK {
			return fmt.Errorf("health check failed: HTTP %d\n%s", status, body)
		}
		return printJSON(status, body)
	case "exchange":
		return cmdExchange(c, args[1:])
	case "mint":
		return cmdMint(c, args[1:])
	case "revoke":
		return cmdRevoke(c, args[1:])
	case "list":
		return cmdList(c, args[1:])
	case "get-session":
		return cmdGetSession(c, args[1:])
	default:
		return fmt.Errorf("unknown command %q (login|health|exchange|mint|revoke|list|get-session)", args[0])
	}
}

func cmdLogin(c *client, args []string) error {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	email := fs.String("email", "", "user email (dev login)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *email == "" {
		return fmt.Errorf("login: --email is required")
	}
	status, body, err := c.do("POST", "/auth/dev-login", map[string]any{"email": *email}, "")
	if err != nil {
		return err
	}
	if status != 200 {
		return fmt.Errorf("login failed: HTTP %d %s", status, body)
	}
	// Persist the session cookie the server set.
	u, err := url.Parse(c.base)
	if err != nil {
		return err
	}
	var cookie *http.Cookie
	for _, ck := range c.http.Jar.Cookies(u) {
		if ck.Name == "aip_session" {
			cookie = ck
		}
	}
	if cookie == nil {
		return fmt.Errorf("login succeeded but no session cookie was set")
	}
	f := sessionFile()
	if f == "" {
		return fmt.Errorf("cannot determine session file location")
	}
	if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
		return err
	}
	b, _ := json.Marshal(map[string]any{"cookie": cookie})
	if err := os.WriteFile(f, b, 0o600); err != nil {
		return err
	}
	fmt.Printf("logged in as %s (session saved to %s)\n", *email, f)
	return nil
}

func cmdExchange(c *client, args []string) error {
	fs := flag.NewFlagSet("exchange", flag.ContinueOnError)
	grant := fs.String("grant", "", "grant id")
	agent := fs.String("agent", "", "agent id")
	session := fs.String("session", "", "session id")
	audience := fs.String("audience", "", "audience host, e.g. api.github.com")
	tool := fs.String("tool", "http.fetch", "tool name")
	idem := fs.String("idempotency-key", "", "Idempotency-Key for safe retries")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *grant == "" || *agent == "" || *audience == "" {
		return fmt.Errorf("exchange: --grant, --agent and --audience are required")
	}
	status, body, err := c.do("POST", "/v1/exchange", map[string]any{
		"grant_id": *grant, "agent_id": *agent, "session_id": *session,
		"audience": *audience, "tool": *tool,
	}, *idem)
	if err != nil {
		return err
	}
	return printJSON(status, body)
}

func cmdMint(c *client, args []string) error {
	fs := flag.NewFlagSet("mint", flag.ContinueOnError)
	tenant := fs.String("tenant", "", "tenant id")
	agent := fs.String("agent", "", "agent id")
	kind := fs.String("kind", "", "secret kind")
	ttl := fs.Int("ttl", 900, "TTL in seconds (max 3600)")
	idem := fs.String("idempotency-key", "", "Idempotency-Key for safe retries")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *tenant == "" || *agent == "" || *kind == "" {
		return fmt.Errorf("mint: --tenant, --agent and --kind are required")
	}
	status, body, err := c.do("POST", "/v1/mint", map[string]any{
		"tenant_id": *tenant, "agent_id": *agent, "kind": *kind, "ttl_seconds": *ttl,
	}, *idem)
	if err != nil {
		return err
	}
	return printJSON(status, body)
}

func cmdRevoke(c *client, args []string) error {
	fs := flag.NewFlagSet("revoke", flag.ContinueOnError)
	kind := fs.String("kind", "", "grant|session|agent|user")
	id := fs.String("id", "", "object id")
	reason := fs.String("reason", "", "reason")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *kind == "" || *id == "" {
		return fmt.Errorf("revoke: --kind and --id are required")
	}
	status, body, err := c.do("POST", "/v1/revoke", map[string]any{
		"kind": *kind, "id": *id, "reason": *reason,
	}, "")
	if err != nil {
		return err
	}
	return printJSON(status, body)
}

func cmdList(c *client, args []string) error {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	limit := fs.Int("limit", 50, "page size (max 200)")
	cursor := fs.String("cursor", "", "cursor from a previous page's next_cursor")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("list: usage: aip list <tenants|teams|agents|grants|policies|audit|sessions|revocations|permission-sets|tools>")
	}
	kind := fs.Arg(0)
	path := "/v1/" + kind
	q := url.Values{}
	if *limit != 50 {
		q.Set("limit", fmt.Sprint(*limit))
	}
	if *cursor != "" {
		q.Set("cursor", *cursor)
	}
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	status, body, err := c.do("GET", path, nil, "")
	if err != nil {
		return err
	}
	return printJSON(status, body)
}

func cmdGetSession(c *client, args []string) error {
	fs := flag.NewFlagSet("get-session", flag.ContinueOnError)
	id := fs.String("id", "", "session id")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *id == "" {
		return fmt.Errorf("get-session: --id is required")
	}
	status, body, err := c.do("GET", "/v1/sessions/"+*id, nil, "")
	if err != nil {
		return err
	}
	return printJSON(status, body)
}
