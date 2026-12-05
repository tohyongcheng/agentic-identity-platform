package attest

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestValidateSPIFFEID(t *testing.T) {
	good := []string{
		"spiffe://acme.example/agents/code-reviewer",
		"spiffe://acme.example/agents/code-reviewer/session/abc123",
		"spiffe://trust.example/ns/default/sa/agent",
	}
	for _, id := range good {
		if err := ValidateSPIFFEID(id); err != nil {
			t.Fatalf("valid id %q rejected: %v", id, err)
		}
	}
	bad := []string{
		"", "acme.example/agents/x", "https://acme.example/agents/x",
		"spiffe://acme.example", "spiffe://acme.example/",
		"spiffe://acme.example//x", "spiffe://acme.example/../x",
		"spiffe://ACME.example/agents/x", "spiffe://acme.example/agents/x?y=1",
		"spiffe://acme.example/agents/x#frag", "spiffe://a b.example/agents/x",
		"spiffe:///agents/x",
	}
	for _, id := range bad {
		if err := ValidateSPIFFEID(id); err == nil {
			t.Fatalf("invalid id %q accepted", id)
		}
	}
	if td, err := TrustDomain("spiffe://acme.example/agents/x"); err != nil || td != "acme.example" {
		t.Fatalf("TrustDomain = %q, %v", td, err)
	}
}

func TestLocalAttestor(t *testing.T) {
	a := LocalAttestor{}
	at, err := a.Attest(context.Background(), AttestRequest{SPIFFEID: "spiffe://acme.example/agents/x"})
	if err != nil {
		t.Fatal(err)
	}
	if at.Attestor != "local-dev" || at.SVID.Type != "local-dev" {
		t.Fatal("local attestation must be labelled local-dev")
	}
	if at.SVID.Expired(time.Now()) {
		t.Fatal("local SVID must not be expired at issue")
	}
	if at.Evidence["warning"] == "" {
		t.Fatal("local attestation must carry the not-real-attestation warning")
	}
	if _, err := a.Attest(context.Background(), AttestRequest{SPIFFEID: "not-a-spiffe-id"}); err == nil {
		t.Fatal("local attestor must reject invalid SPIFFE IDs")
	}
}

// fakeWorkloadAPI returns a canned SVID for one ID.
type fakeWorkloadAPI struct{ id string }

func (f fakeWorkloadAPI) FetchSVID(_ context.Context, spiffeID string) (SVID, map[string]string, error) {
	if spiffeID != f.id {
		return SVID{}, nil, errFakeMismatch
	}
	return SVID{SPIFFEID: spiffeID, Type: "x509", ExpiresAt: time.Now().Add(time.Hour), Raw: []byte("fake-svid")},
		map[string]string{"image": "aip-agent:latest", "node": "node-1"}, nil
}

var errFakeMismatch = errString("no SVID for that id")

type errString string

func (e errString) Error() string { return string(e) }

func TestSpireAttestorStub(t *testing.T) {
	// No API client: honest ErrNotImplemented, never an invented SVID.
	a := &SpireAttestor{}
	_, err := a.Attest(context.Background(), AttestRequest{SPIFFEID: "spiffe://acme.example/agents/x"})
	if err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Fatalf("spire stub without client must return ErrNotImplemented, got %v", err)
	}
	// Invalid ID is rejected before any client call.
	if _, err := a.Attest(context.Background(), AttestRequest{SPIFFEID: "bad"}); err == nil {
		t.Fatal("spire attestor must reject invalid SPIFFE IDs")
	}
	// Socket path that does not exist: clear error.
	a2 := &SpireAttestor{SocketPath: "/nonexistent/spire-agent.sock"}
	if _, err := a2.Attest(context.Background(), AttestRequest{SPIFFEID: "spiffe://acme.example/agents/x"}); err == nil || !strings.Contains(err.Error(), "not reachable") {
		t.Fatalf("missing socket must error clearly, got %v", err)
	}
	// With a fake WorkloadAPI: full attestation, SVID bound to the ID.
	a3 := &SpireAttestor{API: fakeWorkloadAPI{id: "spiffe://acme.example/agents/x"}}
	at, err := a3.Attest(context.Background(), AttestRequest{SPIFFEID: "spiffe://acme.example/agents/x"})
	if err != nil {
		t.Fatal(err)
	}
	if at.Attestor != "spire" || at.SVID.Type != "x509" || at.Evidence["node"] != "node-1" {
		t.Fatalf("spire attestation wrong: %+v", at)
	}
	// Mismatched SVID from the API is rejected.
	a4 := &SpireAttestor{API: fakeWorkloadAPI{id: "spiffe://acme.example/agents/other"}}
	if _, err := a4.Attest(context.Background(), AttestRequest{SPIFFEID: "spiffe://acme.example/agents/x"}); err == nil {
		t.Fatal("mismatched SVID must be rejected")
	}
}
