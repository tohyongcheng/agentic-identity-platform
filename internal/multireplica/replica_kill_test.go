// Replica-kill test (v1.5, spec §13): the closest live proof of the
// Helm multi-replica deployment that this VM can run. A real
// Kubernetes cluster cannot start here — no container can start in
// this VM (runc fails with `setns: operation not permitted`, even
// --privileged; see docs/ha.md) — so kind/k3s are blocked. Instead,
// two REAL server binaries share one Postgres, exactly as two Helm
// replicas would: replica A is SIGKILLed mid-flight, replica B
// keeps serving, the audit chain still verifies, and a revocation
// made on B is honoured by A after it restarts. The Helm chart
// itself is covered by helm lint/template (scripts/verify.sh) and
// the kind install script (scripts/k8s/install-kind.sh) for a
// machine with working containers.
package multireplica

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"database/sql"
	_ "github.com/jackc/pgx/v5/stdlib"
)

// moduleRoot finds the repo root by walking up from this test file
// to go.mod (unlike TestE2ELaptopMode, which hardcodes the canonical
// checkout path and breaks in worktrees).
func moduleRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	dir := filepath.Dir(file)
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found above test file")
		}
		dir = parent
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

// replicaServer is one real server binary.
type replicaServer struct {
	cmd  *exec.Cmd
	base string
	err  bytes.Buffer
}

func startReplica(t *testing.T, bin, dsn, dataDir string, port int) *replicaServer {
	t.Helper()
	cmd := exec.Command(bin, "--mode=server", "--addr", fmt.Sprintf("127.0.0.1:%d", port), "--data-dir", dataDir)
	env := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME")}
	env = append(env,
		"DATABASE_URL="+dsn,
		"AIP_MASTER_KEY="+testKey,
		"AIP_SESSION_SECRET=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"AIP_DEV_LOGIN=true",
	)
	cmd.Env = env
	rs := &replicaServer{cmd: cmd, base: fmt.Sprintf("http://127.0.0.1:%d", port)}
	cmd.Stderr = &rs.err
	if err := cmd.Start(); err != nil {
		t.Fatalf("start replica on %d: %v", port, err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	client := &http.Client{Timeout: 5 * time.Second}
	deadline := time.Now().Add(30 * time.Second)
	for {
		resp, err := client.Get(rs.base + "/healthz")
		if err == nil && resp.StatusCode == 200 {
			_ = resp.Body.Close()
			return rs
		}
		if err == nil {
			_ = resp.Body.Close()
		}
		if time.Now().After(deadline) {
			t.Fatalf("replica on %d did not become healthy: %s", port, rs.err.String())
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func (rs *replicaServer) client(t *testing.T) *http.Client {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, Timeout: 5 * time.Second}
	code, body := rs.post(t, c, "/auth/dev-login", map[string]any{"email": "admin@acme.example"})
	if code != 200 {
		t.Fatalf("dev login on %s: %d %s (server log: %s)", rs.base, code, body, rs.err.String())
	}
	return c
}

func (rs *replicaServer) post(t *testing.T, c *http.Client, path string, body any) (int, string) {
	t.Helper()
	b, _ := json.Marshal(body)
	resp, err := c.Post(rs.base+path, "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatalf("POST %s%s: %v", rs.base, path, err)
	}
	defer resp.Body.Close()
	bb, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(bb)
}

func (rs *replicaServer) get(t *testing.T, c *http.Client, path string) (int, string) {
	t.Helper()
	resp, err := c.Get(rs.base + path)
	if err != nil {
		t.Fatalf("GET %s%s: %v", rs.base, path, err)
	}
	defer resp.Body.Close()
	bb, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(bb)
}

func httpExchange(t *testing.T, rs *replicaServer, c *http.Client) (int, string) {
	t.Helper()
	return rs.post(t, c, "/v1/exchange", map[string]any{
		"grant_id": "grt_demo", "audience": "api.github.com", "tool": "http.fetch",
	})
}

// TestReplicaKillTwoBinaries is the v1.5 live HA proof: kill one
// replica, the other keeps serving, the chain survives, and a
// revocation made on the survivor is honoured by the killed replica
// after it restarts. Needs DATABASE_URL (live Postgres) and the Go
// toolchain to build the server binary.
func TestReplicaKillTwoBinaries(t *testing.T) {
	if testing.Short() {
		t.Skip("replica-kill E2E skipped in -short mode")
	}
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		t.Skip("no DATABASE_URL — replica-kill test not run")
	}
	goBin := filepath.Join(os.Getenv("HOME"), ".local", "go", "bin", "go")
	if _, err := os.Stat(goBin); err != nil {
		t.Skip("go toolchain not at ~/.local/go/bin/go")
	}
	root := moduleRoot(t)

	// Fresh database aip_test_v15, derived from DATABASE_URL.
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatalf("parse DATABASE_URL: %v", err)
	}
	admin, _ := url.Parse(dsn)
	admin.Path = "/postgres"
	adb, err := sql.Open("pgx", admin.String())
	if err != nil {
		t.Fatalf("open postgres admin db: %v", err)
	}
	defer adb.Close()
	if _, err := adb.Exec(`DROP DATABASE IF EXISTS aip_test_v15`); err != nil {
		t.Fatalf("drop aip_test_v15: %v", err)
	}
	if _, err := adb.Exec(`CREATE DATABASE aip_test_v15`); err != nil {
		t.Fatalf("create aip_test_v15: %v", err)
	}
	u.Path = "/aip_test_v15"
	freshDSN := u.String()

	// Build the server binary once.
	dir := t.TempDir()
	bin := filepath.Join(dir, "aip-server")
	build := exec.Command(goBin, "build", "-o", bin, "./cmd/server")
	build.Dir = root
	build.Env = append(os.Environ(), "GOTOOLCHAIN=local", "GOCACHE="+filepath.Join(os.Getenv("HOME"), ".cache", "go-build"), "GOTMPDIR="+filepath.Join(os.Getenv("HOME"), ".cache", "gotmp"))
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build server binary: %v\n%s", err, out)
	}

	// Two replicas, started sequentially so seeding does not race.
	a := startReplica(t, bin, freshDSN, filepath.Join(dir, "data-a"), freePort(t))
	b := startReplica(t, bin, freshDSN, filepath.Join(dir, "data-b"), freePort(t))

	// Exchange works on A.
	ca := a.client(t)
	if code, body := httpExchange(t, a, ca); code != 200 {
		t.Fatalf("exchange on A before kill: %d %s", code, body)
	}

	// SIGKILL A mid-flight.
	if err := a.cmd.Process.Kill(); err != nil {
		t.Fatalf("kill replica A: %v", err)
	}
	_ = a.cmd.Wait()

	// B keeps serving, and the audit chain still verifies.
	cb := b.client(t)
	if code, body := httpExchange(t, b, cb); code != 200 {
		t.Fatalf("exchange on B after A killed: %d %s (B log: %s)", code, body, b.err.String())
	}
	if code, body := b.get(t, cb, "/v1/audit/verify?tenant_id=tnt_demo"); code != 200 || !strings.Contains(body, `"verified":true`) {
		t.Fatalf("audit verify on B after kill: %d %s", code, body)
	}

	// Revoke on B, then restart A: A must honour the revocation.
	if code, body := b.post(t, cb, "/v1/revoke", map[string]any{"kind": "grant", "id": "grt_demo", "reason": "replica-kill test"}); code != 200 {
		t.Fatalf("revoke on B: %d %s", code, body)
	}
	a2 := startReplica(t, bin, freshDSN, filepath.Join(dir, "data-a2"), freePort(t))
	ca2 := a2.client(t)
	if code, body := httpExchange(t, a2, ca2); code == 200 {
		t.Fatalf("exchange on restarted A after revoke must be denied, got 200 %s", body)
	}
	if code, body := a2.get(t, ca2, "/v1/audit/verify?tenant_id=tnt_demo"); code != 200 || !strings.Contains(body, `"verified":true`) {
		t.Fatalf("audit verify on restarted A: %d %s", code, body)
	}
}
