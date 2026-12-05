package chain

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/attest"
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
	vc, err := VerifyAttested(context.Background(), db, tnt, root,
		[]string{"root", "child", "leaf"}, time.Now(), attest.LocalAttestor{})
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
	if _, err := VerifyAttested(context.Background(), db, tnt, root,
		[]string{"root", "child", "leaf"}, time.Now(), att); err == nil {
		t.Fatal("chain with an unattested hop verified")
	}
}

// TestVerifyAttestedRefusesExpiredSVID (v1.1): a hop whose SVID
// has expired fails the chain.
func TestVerifyAttestedRefusesExpiredSVID(t *testing.T) {
	db, tnt, _ := seed(t)
	root := db.Grants["grt-leaf"]
	if _, err := VerifyAttested(context.Background(), db, tnt, root,
		[]string{"root", "child", "leaf"}, time.Now(), expiredAttestor{}); err == nil {
		t.Fatal("chain with an expired SVID verified")
	}
}

// TestVerifyAttestedNilFallsBack: a nil attestor is plain Verify.
func TestVerifyAttestedNilFallsBack(t *testing.T) {
	db, tnt, _ := seed(t)
	root := db.Grants["grt-leaf"]
	if _, err := VerifyAttested(context.Background(), db, tnt, root,
		[]string{"root", "child", "leaf"}, time.Now(), nil); err != nil {
		t.Fatalf("nil attestor must fall back to Verify: %v", err)
	}
}
