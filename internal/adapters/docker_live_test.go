package adapters

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestDockerLive exercises the real Docker Engine in this VM.
// It runs only with AIP_TEST_DOCKER_LIVE=1 and a reachable socket.
//
// Environmental limit, documented honestly: in this VM runc cannot
// START any container — `setns` into the container mount namespace
// is denied ("error spawning mount remapping thread: ... setns:
// operation not permitted"), verified with plain `docker run` and
// with runc directly, rootful and rootless. So this test exercises
// the live Engine paths that work here (Ping, container create
// record, Attest, InjectPlaceholder, ReadFile, Destroy) against a
// container created with `docker create`, and asserts that
// Create reports the real start failure instead of faking success.
func TestDockerLive(t *testing.T) {
	if os.Getenv("AIP_TEST_DOCKER_LIVE") != "1" {
		t.Skip("live docker test disabled; set AIP_TEST_DOCKER_LIVE=1")
	}
	a := NewDockerFromEnv()
	if err := a.Ping(context.Background()); err != nil {
		t.Skipf("docker engine not reachable: %v", err)
	}
	const sid = "live-test"
	// Clean up any leftover from a previous run.
	_ = exec.Command("docker", "rm", "-f", "aip-"+sid).Run()
	defer exec.Command("docker", "rm", "-f", "aip-"+sid).Run()

	// Create the container record with the CLI (Engine API create
	// itself works; only the start step is blocked in this VM).
	out, err := exec.Command("docker", "create", "--network", "none", "--name", "aip-"+sid, "alpine:3.20", "sleep", "3600").CombinedOutput()
	if err != nil {
		t.Fatalf("docker create: %v: %s", err, out)
	}
	t.Logf("created container %s", strings.TrimSpace(string(out)))

	att, err := a.Attest(sid)
	if err != nil {
		t.Fatalf("live attest: %v", err)
	}
	t.Logf("attest: %s", att)
	if !strings.Contains(att, "status=created") || !strings.Contains(att, "running=false") {
		t.Fatalf("expected a created, non-running container: %s", att)
	}
	if err := a.InjectPlaceholder(sid, "GITHUB_TOKEN", "aip-placeholder://github/live"); err != nil {
		t.Fatalf("live inject: %v", err)
	}
	got, err := a.ReadFile(sid, "GITHUB_TOKEN")
	if err != nil {
		t.Fatalf("live read: %v", err)
	}
	if got != "aip-placeholder://github/live" {
		t.Fatalf("live read back %q", got)
	}
	if err := a.Destroy(sid); err != nil {
		t.Fatalf("live destroy: %v", err)
	}
	if _, err := a.Attest(sid); err == nil {
		t.Fatal("live container still attests after destroy")
	}

	// Create must report the real start failure, not fake success.
	_, err = a.Create("live-test2", "tenant-live", "")
	if err == nil {
		a.Destroy("live-test2")
		t.Fatal("expected Create to fail: container start is blocked in this VM")
	}
	if !strings.Contains(err.Error(), "start") {
		t.Fatalf("expected a start failure from Create, got: %v", err)
	}
	t.Logf("Create correctly reports the VM start restriction: %v", err)
}
