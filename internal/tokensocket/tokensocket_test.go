package tokensocket

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// stubMinter mints numbered tokens with a configurable TTL and an
// optional failure after N mints.
type stubMinter struct {
	ttl     time.Duration
	failAt  int // mint number that fails (0 = never)
	calls   atomic.Int32
	counter atomic.Int32
}

func (m *stubMinter) MintToken(_ context.Context) (string, time.Time, error) {
	n := m.calls.Add(1)
	if m.failAt > 0 && int(n) >= m.failAt {
		return "", time.Time{}, errors.New("mint failed")
	}
	tok := "tok_" + itoa(int(m.counter.Add(1)))
	return tok, time.Now().Add(m.ttl), nil
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func startTestServer(t *testing.T, minter Minter) (*Server, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "broker.sock")
	srv := NewServer(path, minter)
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(srv.Stop)
	return srv, path
}

func TestSocketServesToken(t *testing.T) {
	_, path := startTestServer(t, &stubMinter{ttl: time.Minute})
	got, err := ResolveToken(path)
	if err != nil {
		t.Fatalf("ResolveToken: %v", err)
	}
	if got != "tok_1" {
		t.Fatalf("got %q, want tok_1", got)
	}
}

func TestSocketCachesUntilMargin(t *testing.T) {
	minter := &stubMinter{ttl: time.Minute}
	_, path := startTestServer(t, minter)
	if _, err := ResolveToken(path); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveToken(path); err != nil {
		t.Fatal(err)
	}
	if minter.calls.Load() != 1 {
		t.Fatalf("mint called %d times, want 1 (cached)", minter.calls.Load())
	}
}

func TestSocketRefreshesAfterExpiry(t *testing.T) {
	// 2s TTL, margin capped at half the TTL (1s): after 2s the next
	// read must re-mint instead of serving the old token.
	minter := &stubMinter{ttl: 2 * time.Second}
	_, path := startTestServer(t, minter)
	first, err := ResolveToken(path)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(2500 * time.Millisecond)
	second, err := ResolveToken(path)
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Fatalf("token was not refreshed: both %q", first)
	}
	if minter.calls.Load() != 2 {
		t.Fatalf("mint called %d times, want 2", minter.calls.Load())
	}
}

func TestSocketNeverServesStaleOnMintFailure(t *testing.T) {
	minter := &stubMinter{ttl: 2 * time.Second, failAt: 2}
	_, path := startTestServer(t, minter)
	if _, err := ResolveToken(path); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2500 * time.Millisecond)
	if _, err := ResolveToken(path); err == nil {
		t.Fatal("expected an error after the grant stopped minting, got a token")
	}
	// A later mint failure must not resurrect the old token either.
	if _, err := ResolveToken(path); err == nil {
		t.Fatal("expected an error on retry, got a token")
	}
}

func TestSocketRejectsBadTokens(t *testing.T) {
	for _, bad := range []string{"", "tok with\nnewline", strings.Repeat("x", MaxTokenBytes+1)} {
		if err := ValidateToken(bad); err == nil {
			t.Fatalf("ValidateToken(%q) passed, want an error", bad[:min(len(bad), 20)])
		}
	}
}

func TestSocketOnlyServesGetToken(t *testing.T) {
	_, path := startTestServer(t, &stubMinter{ttl: time.Minute})
	// POST /token must not mint or serve.
	req, _ := http.NewRequest(http.MethodPost, "http://unix/token", nil)
	_ = req
	// ResolveToken only speaks GET; use a raw client for the negative.
	conn, err := dialUnix(path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("POST /token HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, _ := conn.Read(buf)
	if !strings.Contains(string(buf[:n]), "405") {
		t.Fatalf("POST /token answered %q, want 405", string(buf[:n]))
	}
	// Unknown path is 404.
	conn2, err := dialUnix(path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.Close()
	_ = conn2.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn2.Write([]byte("GET /other HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	n, _ = conn2.Read(buf)
	if !strings.Contains(string(buf[:n]), "404") {
		t.Fatalf("GET /other answered %q, want 404", string(buf[:n]))
	}
}

func TestSocketFilePermissions(t *testing.T) {
	_, path := startTestServer(t, &stubMinter{ttl: time.Minute})
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("socket perms %o, want 0600", st.Mode().Perm())
	}
	if st.Mode()&os.ModeSocket == 0 {
		t.Fatal("path is not a socket")
	}
}

func TestExchangeMinterValidation(t *testing.T) {
	m := &ExchangeMinter{}
	if _, _, err := m.MintToken(context.Background()); err == nil {
		t.Fatal("empty minter minted, want an error")
	}
	m = &ExchangeMinter{BrokerURL: "http://127.0.0.1:1", GrantID: "g", AgentID: "a", Audience: "api.github.com"}
	if _, _, err := m.MintToken(context.Background()); err == nil {
		t.Fatal("minter without auth minted, want an error")
	}
}

func dialUnix(path string) (net.Conn, error) {
	return net.DialTimeout("unix", path, 5*time.Second)
}
