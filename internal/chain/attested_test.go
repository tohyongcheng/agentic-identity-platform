package chain

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/attest"
	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
)


// failingAttestor refuses one SPIFFE ID.
type failingAttestor struct{ refuse string }

func (f failingAttestor) Name() string { return "test-failing" }
func (f failingAttestor) Attest(_ context.Context, req attest.AttestRequest) (*attest.Attestation, error) {
	if req.SPIFFEID == f.refuse {
		return nil, errors.New("attestation refused for this workload")
	}
	return attest.LocalAttestor{}.Attest(context.Background(), req)
}

// expiredAttestor returns an expired SVID.
type expiredAttestor struct{}

func (expiredAttestor) Name() string { return "test-expired" }
func (e expiredAttestor) Attest(_ context.Context, req attest.AttestRequest) (*attest.Attestation, error) {
	at, err := attest.LocalAttestor{}.Attest(context.Background(), req)
	if err != nil {
		return nil, err
	}
	at.SVID.ExpiresAt = time.Now().Add(-time.Hour)
	return at, nil
}

// TestVerifyAttestedLocal (v1.1): with a working attestor, a valid
// chain verifies and the effective permissions are unchanged.
func TestVerifyAttestedLocal(t *testing.T) {
	db, tnt, _ := seed(t)
	root := db.Grants["grt-leaf"]
	vc, err := VerifyAttested(db, tnt, root,
		[]string{"root", "child", "leaf"}, time.Now(), attest.LocalAttestor{}, nil)
	if err != nil {
		t.Fatalf("VerifyAttested with LocalAttestor: %v", err)
	}
	if len(vc.EffectivePermissions) != 1 || vc.EffectivePermissions[0] != "read" {
		t.Fatalf("effective permissions wrong: %v", vc.EffectivePermissions)
	}
}

// TestVerifyAttestedRefusesUnattestedHop (v1.1): a hop that cannot
// be attested fails the whole chain.
func TestVerifyAttestedRefusesUnattestedHop(t *testing.T) {
	db, tnt, _ := seed(t)
	root := db.Grants["grt-leaf"]
	att := failingAttestor{refuse: "spiffe://acme.example/agents/child"}
	if _, err := VerifyAttested(db, tnt, root,
		[]string{"root", "child", "leaf"}, time.Now(), att, nil); err == nil {
		t.Fatal("chain with an unattested hop verified")
	}
}

// TestVerifyAttestedRefusesExpiredSVID (v1.1): a hop whose SVID
// has expired fails the chain.
func TestVerifyAttestedRefusesExpiredSVID(t *testing.T) {
	db, tnt, _ := seed(t)
	root := db.Grants["grt-leaf"]
	if _, err := VerifyAttested(db, tnt, root,
		[]string{"root", "child", "leaf"}, time.Now(), expiredAttestor{}, nil); err == nil {
		t.Fatal("chain with an expired SVID verified")
	}
}

// TestVerifyAttestedNilFallsBack: a nil attestor is plain Verify.
func TestVerifyAttestedNilFallsBack(t *testing.T) {
	db, tnt, _ := seed(t)
	root := db.Grants["grt-leaf"]
	if _, err := VerifyAttested(db, tnt, root,
		[]string{"root", "child", "leaf"}, time.Now(), nil, nil); err != nil {
		t.Fatalf("nil attestor must fall back to Verify: %v", err)
	}
}

// stubRemoteAttestor attests whatever endpoint it is pointed at,
// returning a local-dev attestation for the requested SPIFFE ID.
type stubRemoteAttestor struct {
	seenEndpoints []string
	fail          error
}

func (s *stubRemoteAttestor) Name() string { return "stub-remote" }

func (s *stubRemoteAttestor) AttestRemote(_ context.Context, endpoint string, req attest.AttestRequest) (*attest.Attestation, error) {
	s.seenEndpoints = append(s.seenEndpoints, endpoint)
	if s.fail != nil {
		return nil, s.fail
	}
	return &attest.Attestation{
		SPIFFEID:   req.SPIFFEID,
		SVID:       attest.SVID{SPIFFEID: req.SPIFFEID, Type: "x509", ExpiresAt: time.Now().Add(time.Hour)},
		AttestedAt: time.Now(),
		Attestor:   "stub-remote",
	}, nil
}

func TestVerifyAttestedLocalHops(t *testing.T) {
	db, tnt, _ := seed(t)
	root := &store.Grant{ID: "grt-leaf", TenantID: "tnt", UserID: "u1", AgentID: "leaf", PermissionSet: "ps", Permissions: []string{"read"}, Services: []string{"api.github.com"}, ExpiresAt: time.Now().Add(time.Hour)}
	vc, err := VerifyAttested(db, tnt, root, []string{"root", "child", "leaf"}, time.Now(), attest.LocalAttestor{}, nil)
	if err != nil {
		t.Fatalf("local hops: %v", err)
	}
	if vc.Depth != 3 {
		t.Fatalf("depth = %d", vc.Depth)
	}
}

func TestVerifyAttestedCrossHostHop(t *testing.T) {
	db, tnt, _ := seed(t)
	// The child hop runs on another host: its agent record points
	// at the peer that can attest it.
	child, _ := db.Agent("child")
	child.AttestEndpoint = "http://peer-host:8080"
	if err := db.PutAgent(child); err != nil {
		t.Fatal(err)
	}
	root := &store.Grant{ID: "grt-leaf", TenantID: "tnt", UserID: "u1", AgentID: "leaf", PermissionSet: "ps", Permissions: []string{"read"}, Services: []string{"api.github.com"}, ExpiresAt: time.Now().Add(time.Hour)}
	remote := &stubRemoteAttestor{}
	vc, err := VerifyAttested(db, tnt, root, []string{"root", "child", "leaf"}, time.Now(), attest.LocalAttestor{}, remote)
	if err != nil {
		t.Fatalf("cross-host hop: %v", err)
	}
	if vc.Depth != 3 {
		t.Fatalf("depth = %d", vc.Depth)
	}
	if len(remote.seenEndpoints) != 1 || remote.seenEndpoints[0] != "http://peer-host:8080" {
		t.Fatalf("remote attestor called with %v, want [http://peer-host:8080]", remote.seenEndpoints)
	}
}

func TestVerifyAttestedRemoteRefusal(t *testing.T) {
	db, tnt, _ := seed(t)
	child, _ := db.Agent("child")
	child.AttestEndpoint = "http://peer-host:8080"
	if err := db.PutAgent(child); err != nil {
		t.Fatal(err)
	}
	root := &store.Grant{ID: "grt-leaf", TenantID: "tnt", UserID: "u1", AgentID: "leaf", PermissionSet: "ps", Permissions: []string{"read"}, Services: []string{"api.github.com"}, ExpiresAt: time.Now().Add(time.Hour)}

	// Remote attestation fails: the chain is refused.
	remote := &stubRemoteAttestor{fail: errors.New("peer unreachable")}
	if _, err := VerifyAttested(db, tnt, root, []string{"root", "child", "leaf"}, time.Now(), attest.LocalAttestor{}, remote); err == nil {
		t.Fatalf("expected refusal when remote attestation fails")
	}
	// No remote attestor configured at all: a cross-host hop is
	// refused rather than silently unattested.
	if _, err := VerifyAttested(db, tnt, root, []string{"root", "child", "leaf"}, time.Now(), attest.LocalAttestor{}, nil); err == nil {
		t.Fatalf("expected refusal when no remote attestor is configured")
	}
}

func TestVerifyAttestedNoAttestorsIsVerify(t *testing.T) {
	db, tnt, root := seed(t)
	if _, err := VerifyAttested(db, tnt, root, nil, time.Now(), nil, nil); err != nil {
		t.Fatalf("no attestors must behave like Verify: %v", err)	}
}
