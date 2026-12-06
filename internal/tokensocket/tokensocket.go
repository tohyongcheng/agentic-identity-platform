// Package tokensocket serves AIP exchange tokens over a private Unix
// socket in Omnigent's credential-broker protocol, and resolves them
// back the way Omnigent's credential proxy does.
//
// The protocol is Omnigent's, verified against
// ~/workspace/omnigent/omnigent/inner/credential_proxy.py
// (_resolve_secret, unix_socket branch) and
// omnigent/spec/parser.py (~L1685, _CredentialSourceModel):
//
//   - the consumer dials a Unix socket and sends exactly
//     "GET /token HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
//   - the server answers 200 with the current token as the plain-text
//     body (≤ 64 KiB, no CR/LF); any other status is a failure and the
//     consumer must never fall back to a stale token
//     (RefreshingSecretProvider re-resolves on refresh_interval_seconds
//     and a failed refresh never returns the old secret).
//
// The server side mints through POST /v1/exchange against the shared
// AIP broker, so the token is always a 5-minute, audience-bound token
// for one grant — the socket never holds a refresh token, never holds
// a vault key, and never serves a token past its expiry. On any mint
// failure it answers 503 and drops its cache, so a revoked grant can
// never be served a stale token.
//
// This package is stdlib only. It is the "Option 1" socket source
// from docs/omnigent-integration.md §3.1: it runs next to the
// Omnigent server (the trusted parent), not inside the sandbox, and
// not in the broker — the broker stays a shared service the socket
// calls over the private network with the gateway key.
package tokensocket

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// MaxTokenBytes is Omnigent's broker-token ceiling
// (credential_proxy.py _MAX_BROKER_TOKEN_BYTES = 65536). A token
// longer than this is refused, never truncated.
const MaxTokenBytes = 65536

// BrokerTimeout bounds one exchange call. Omnigent gives the socket
// 5s end to end, so the exchange must fit inside that.
const BrokerTimeout = 4 * time.Second

// DefaultRefreshMargin is how early a cached token is refreshed
// before its expiry. The socket serves the token for at most
// expiry-margin, so a consumer with refresh_interval_seconds below
// the token TTL always gets a live token.
const DefaultRefreshMargin = 60 * time.Second

// Minter mints one current token for the socket's grant/audience.
// MintToken returns the token and its absolute expiry.
type Minter interface {
	MintToken(ctx context.Context) (token string, expiresAt time.Time, err error)
}

// ExchangeMinter mints via POST /v1/exchange on the shared AIP
// broker. Auth is the gateway key (production) or a login session
// cookie (dev / harness). It never logs or returns anything but the
// access token of the exchange response.
type ExchangeMinter struct {
	BrokerURL     string // e.g. https://aip-gateway.internal:8080
	GatewayKey    string // X-AIP-Gateway-Key; empty means session-cookie auth
	SessionCookie string // value of the aip_session cookie; used only when GatewayKey is empty
	GrantID       string
	AgentID       string
	SessionID     string
	Audience      string // e.g. api.github.com
	PermissionSet string // must equal the grant's permission set; empty means "grant default"
	Tool          string // e.g. http.fetch; empty defaults to http.fetch
	HTTPClient    *http.Client
}

func (m *ExchangeMinter) httpClient() *http.Client {
	if m.HTTPClient != nil {
		return m.HTTPClient
	}
	return &http.Client{Timeout: BrokerTimeout}
}

// MintToken calls POST /v1/exchange and returns the access token and
// its expiry. A 202 step-up, a 403, or any non-200 is an error: the
// socket must never mint a token the broker refused.
func (m *ExchangeMinter) MintToken(ctx context.Context) (string, time.Time, error) {
	if m.BrokerURL == "" || m.GrantID == "" || m.AgentID == "" || m.Audience == "" {
		return "", time.Time{}, errors.New("tokensocket: broker URL, grant, agent and audience are all required")
	}
	if m.GatewayKey == "" && m.SessionCookie == "" {
		return "", time.Time{}, errors.New("tokensocket: gateway key or session cookie required")
	}
	tool := m.Tool
	if tool == "" {
		tool = "http.fetch"
	}
	body, err := json.Marshal(map[string]any{
		"grant_id":                 m.GrantID,
		"agent_id":                 m.AgentID,
		"session_id":               m.SessionID,
		"audience":                 m.Audience,
		"requested_permission_set": m.PermissionSet,
		"tool":                     tool,
	})
	if err != nil {
		return "", time.Time{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimSuffix(m.BrokerURL, "/")+"/v1/exchange", strings.NewReader(string(body)))
	if err != nil {
		return "", time.Time{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	if m.GatewayKey != "" {
		req.Header.Set("X-AIP-Gateway-Key", m.GatewayKey)
	} else {
		req.AddCookie(&http.Cookie{Name: "aip_session", Value: m.SessionCookie})
	}
	resp, err := m.httpClient().Do(req)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("tokensocket: exchange call failed: %w", err)
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", time.Time{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return "", time.Time{}, fmt.Errorf("tokensocket: exchange denied (%d)", resp.StatusCode)
	}
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(respBody, &out); err != nil {
		return "", time.Time{}, fmt.Errorf("tokensocket: bad exchange response: %w", err)
	}
	if err := ValidateToken(out.AccessToken); err != nil {
		return "", time.Time{}, err
	}
	expiresIn := out.ExpiresIn
	if expiresIn <= 0 {
		expiresIn = 300
	}
	return out.AccessToken, time.Now().Add(time.Duration(expiresIn) * time.Second), nil
}

// ValidateToken enforces Omnigent's broker-token shape: non-empty,
// ≤ 64 KiB, no CR/LF. A token failing this is never served.
func ValidateToken(token string) error {
	if token == "" {
		return errors.New("tokensocket: empty token")
	}
	if len(token) > MaxTokenBytes {
		return errors.New("tokensocket: token exceeds 64 KiB")
	}
	if strings.ContainsAny(token, "\r\n") {
		return errors.New("tokensocket: token contains CR/LF")
	}
	return nil
}

// Server serves GET /token on a private Unix socket. Only that one
// path exists; anything else is 404, and only GET is allowed.
type Server struct {
	SocketPath string
	Minter     Minter
	// RefreshMargin is how early a cached token is re-minted. Zero
	// means DefaultRefreshMargin. The effective margin is capped at
	// half the token's TTL, so a short-lived token still refreshes
	// instead of being served stale.
	RefreshMargin time.Duration

	mu        sync.Mutex
	listener  net.Listener
	cached    string
	expiresAt time.Time
	ttl       time.Duration
}

// NewServer builds a socket server for one grant/audience.
func NewServer(socketPath string, minter Minter) *Server {
	return &Server{SocketPath: socketPath, Minter: minter}
}

func (s *Server) margin() time.Duration {
	m := s.RefreshMargin
	if m == 0 {
		m = DefaultRefreshMargin
	}
	if s.ttl > 0 && m > s.ttl/2 {
		m = s.ttl / 2
	}
	return m
}

// Start creates the socket (0600, parent dir 0700) and serves. The
// socket path must not already exist as a non-socket.
func (s *Server) Start() error {
	if s.Minter == nil {
		return errors.New("tokensocket: minter required")
	}
	if err := os.MkdirAll(filepath.Dir(s.SocketPath), 0o700); err != nil {
		return err
	}
	if st, err := os.Stat(s.SocketPath); err == nil {
		if st.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("tokensocket: %s exists and is not a socket", s.SocketPath)
		}
		if err := os.Remove(s.SocketPath); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	ln, err := net.Listen("unix", s.SocketPath)
	if err != nil {
		return err
	}
	if err := os.Chmod(s.SocketPath, 0o600); err != nil {
		ln.Close()
		return err
	}
	s.listener = ln
	mux := http.NewServeMux()
	mux.HandleFunc("/token", s.handleToken)
	go func() { _ = http.Serve(ln, mux) }()
	return nil
}

// Stop closes the listener and removes the socket file.
func (s *Server) Stop() {
	if s.listener != nil {
		s.listener.Close()
	}
	_ = os.Remove(s.SocketPath)
}

func (s *Server) handleToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	token, err := s.token(r.Context())
	if err != nil {
		// Never serve a stale token: a mint failure is a 503, and
		// Omnigent treats any non-200 as "broker unavailable".
		http.Error(w, "token unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	_, _ = io.WriteString(w, token)
}

// token returns the cached token while it is live, re-minting when
// it is within the refresh margin of expiry. A mint error clears
// the cache, so the next call retries instead of serving stale.
func (s *Server) token(ctx context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if s.cached != "" && now.Before(s.expiresAt.Add(-s.margin())) {
		return s.cached, nil
	}
	ctx, cancel := context.WithTimeout(ctx, BrokerTimeout)
	defer cancel()
	token, expiresAt, err := s.Minter.MintToken(ctx)
	if err != nil {
		s.cached = ""
		s.expiresAt = time.Time{}
		return "", err
	}
	if err := ValidateToken(token); err != nil {
		s.cached = ""
		s.expiresAt = time.Time{}
		return "", err
	}
	s.cached = token
	s.expiresAt = expiresAt
	s.ttl = time.Until(expiresAt)
	return token, nil
}

// ResolveToken reads the current token from a broker socket the way
// Omnigent's credential proxy does (credential_proxy.py,
// _resolve_secret, unix_socket branch): one Unix-socket GET /token
// with a 5s deadline, body ≤ 64 KiB, token stripped, CR/LF rejected.
// It is the simulated Omnigent consumer used by the slice E2E test
// and by operators debugging a socket by hand.
func ResolveToken(socketPath string) (string, error) {
	conn, err := net.DialTimeout("unix", socketPath, 5*time.Second)
	if err != nil {
		return "", fmt.Errorf("tokensocket: broker unavailable: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("GET /token HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")); err != nil {
		return "", fmt.Errorf("tokensocket: broker unavailable: %w", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return "", fmt.Errorf("tokensocket: broker returned an invalid response: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("tokensocket: broker returned an unsuccessful response (%d)", resp.StatusCode)
	}
	payload, err := io.ReadAll(io.LimitReader(resp.Body, MaxTokenBytes+1))
	if err != nil {
		return "", err
	}
	if len(payload) > MaxTokenBytes {
		return "", errors.New("tokensocket: broker response is too large")
	}
	token := strings.TrimSpace(string(payload))
	if err := ValidateToken(token); err != nil {
		return "", fmt.Errorf("tokensocket: broker returned an invalid token: %w", err)
	}
	return token, nil
}
