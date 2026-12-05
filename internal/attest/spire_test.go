package attest

import (
	"context"
	"net"
	"path/filepath"
	"testing"
	"time"
)

// TestSpireWorkloadAPIFailClosed proves the real gRPC client fails
// closed: no agent socket, no SVID — never an invented one.
func TestSpireWorkloadAPIFailClosed(t *testing.T) {
	ctx := context.Background()

	// Missing socket: dial/connect must fail.
	api := NewSpireWorkloadAPI("/nonexistent/spire-agent.sock")
	if _, _, err := api.FetchSVID(ctx, "spiffe://acme.example/agents/x"); err == nil {
		t.Fatal("FetchSVID against a missing agent socket must fail")
	}

	// A Unix socket that accepts connections but speaks no gRPC:
	// the Workload API call must fail, not hang or return a fake SVID.
	dir := t.TempDir()
	sock := filepath.Join(dir, "agent.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			// Accept and close without speaking gRPC.
			time.Sleep(50 * time.Millisecond)
			c.Close()
		}
	}()
	api2 := NewSpireWorkloadAPI(sock)
	ctx2, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if _, _, err := api2.FetchSVID(ctx2, "spiffe://acme.example/agents/x"); err == nil {
		t.Fatal("FetchSVID against a non-gRPC socket must fail")
	}
}

// TestSpireWorkloadAPIAddr checks the address derivation.
func TestSpireWorkloadAPIAddr(t *testing.T) {
	if got := NewSpireWorkloadAPI("").Addr(); got != "unix://"+DefaultSpireSocket {
		t.Fatalf("default addr = %q", got)
	}
	if got := NewSpireWorkloadAPI("/run/spire/sockets/agent.sock").Addr(); got != "unix:///run/spire/sockets/agent.sock" {
		t.Fatalf("addr = %q", got)
	}
}

// TestNewSpireAttestorFromEnv wires a real client (not nil) and
// attests fail-closed when the agent is not there.
func TestNewSpireAttestorFromEnv(t *testing.T) {
	t.Setenv("SPIRE_AGENT_SOCKET", "/nonexistent/spire-agent.sock")
	a := NewSpireAttestorFromEnv()
	if a.API == nil {
		t.Fatal("NewSpireAttestorFromEnv must wire a real WorkloadAPI client, got nil")
	}
	if a.Name() != "spire" {
		t.Fatalf("attestor name = %q", a.Name())
	}
	_, err := a.Attest(context.Background(), AttestRequest{SPIFFEID: "spiffe://acme.example/agents/x"})
	if err == nil {
		t.Fatal("attest against a missing agent must fail")
	}
}

// TestSVIDCacheRotation proves the cache records rotations: same ID,
// new expiry => one rotation, Get returns the fresh SVID.
func TestSVIDCacheRotation(t *testing.T) {
	c := NewSVIDCache()
	now := time.Now()
	first := map[string]SVID{
		"spiffe://acme.example/agents/x": {SPIFFEID: "spiffe://acme.example/agents/x", Type: "x509", ExpiresAt: now.Add(time.Hour)},
	}
	c.Apply(first)
	if got := c.Rotations(); got != 0 {
		t.Fatalf("rotations after first apply = %d, want 0", got)
	}
	// Same SVID again: no rotation.
	c.Apply(first)
	if got := c.Rotations(); got != 0 {
		t.Fatalf("rotations after identical apply = %d, want 0", got)
	}
	// Rotated SVID: new expiry => one rotation.
	rotated := map[string]SVID{
		"spiffe://acme.example/agents/x": {SPIFFEID: "spiffe://acme.example/agents/x", Type: "x509", ExpiresAt: now.Add(2 * time.Hour)},
	}
	var seen string
	c.OnRotate = func(id string, _, _ SVID) { seen = id }
	c.Apply(rotated)
	if got := c.Rotations(); got != 1 {
		t.Fatalf("rotations after rotation = %d, want 1", got)
	}
	if seen != "spiffe://acme.example/agents/x" {
		t.Fatalf("OnRotate not called for the rotated ID, got %q", seen)
	}
	got, ok := c.Get("spiffe://acme.example/agents/x")
	if !ok || !got.ExpiresAt.Equal(now.Add(2*time.Hour)) {
		t.Fatalf("Get after rotation = %+v, %v", got, ok)
	}
	if _, ok := c.Get("spiffe://acme.example/agents/nope"); ok {
		t.Fatal("Get for unknown ID must return false")
	}
	if c.LastUpdate().IsZero() {
		t.Fatal("LastUpdate must be set after Apply")
	}
}
