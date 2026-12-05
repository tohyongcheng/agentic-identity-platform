package secrets

import (
	"strings"
	"testing"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/vault"
)

const testKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func testLocal(t *testing.T) *LocalVaultProvider {
	t.Helper()
	v, _ := vault.New(testKey)
	return NewLocalVaultProvider(v)
}

func TestLocalGetPutRoundTrip(t *testing.T) {
	p := testLocal(t)
	if err := p.Put("tnt", "github-token", "ghp_secret123"); err != nil {
		t.Fatal(err)
	}
	s, err := p.Get("tnt", "github-token")
	if err != nil || s.Value != "ghp_secret123" || s.Version != 1 {
		t.Fatalf("get: %+v %v", s, err)
	}
}

func TestLocalCrossTenantIsolation(t *testing.T) {
	p := testLocal(t)
	_ = p.Put("tnt-a", "token", "value-a")
	if _, err := p.Get("tnt-b", "token"); err == nil {
		t.Fatal("another tenant must not read the secret")
	}
	// Same name in another tenant is a different secret.
	if err := p.Put("tnt-b", "token", "value-b"); err != nil {
		t.Fatal(err)
	}
	s, err := p.Get("tnt-b", "token")
	if err != nil || s.Value != "value-b" {
		t.Fatalf("tenant-b secret wrong: %+v %v", s, err)
	}
	s, _ = p.Get("tnt-a", "token")
	if s.Value != "value-a" {
		t.Fatalf("tenant-a secret must be unchanged: %q", s.Value)
	}
}

func TestLocalGetNotFound(t *testing.T) {
	p := testLocal(t)
	if _, err := p.Get("tnt", "nope"); err == nil {
		t.Fatal("missing secret must error")
	}
}

func TestLocalRotate(t *testing.T) {
	p := testLocal(t)
	_ = p.Put("tnt", "token", "v1-value")
	before, _ := p.Get("tnt", "token")
	after, err := p.Rotate("tnt", "token")
	if err != nil {
		t.Fatal(err)
	}
	if after.Value == before.Value {
		t.Fatal("rotation must change the value")
	}
	if after.Version <= before.Version {
		t.Fatalf("rotation must bump the version: %d -> %d", before.Version, after.Version)
	}
	// Old value is gone: Get returns the new value.
	cur, _ := p.Get("tnt", "token")
	if cur.Value != after.Value {
		t.Fatal("Get after rotate must return the new value")
	}
	// Rotate of a missing secret errors.
	if _, err := p.Rotate("tnt", "nope"); err == nil {
		t.Fatal("rotate of missing secret must error")
	}
}

func TestLocalMintLeaseAndRevoke(t *testing.T) {
	p := testLocal(t)
	l, err := p.MintLease("tnt", "agt", "aws-sts", 5*time.Minute)
	if err != nil || l.Value == "" {
		t.Fatalf("mint: %v", err)
	}
	if !l.Live(time.Now()) {
		t.Fatal("fresh lease must be live")
	}
	if err := p.Revoke("tnt", l.ID); err != nil {
		t.Fatal(err)
	}
	// MintLease returns a copy; the stored lease is the source of truth.
	if !p.leases[l.ID].Revoked {
		t.Fatal("revoked lease must be marked revoked")
	}
	if p.leases[l.ID].Live(time.Now()) {
		t.Fatal("revoked lease must not be live")
	}
	// Cross-tenant revoke must fail.
	l2, _ := p.MintLease("tnt", "agt", "aws-sts", 5*time.Minute)
	if err := p.Revoke("other-tenant", l2.ID); err == nil {
		t.Fatal("cross-tenant revoke must fail")
	}
	// Revoke of unknown id errors.
	if err := p.Revoke("tnt", "no-such-lease"); err == nil {
		t.Fatal("revoke of unknown id must error")
	}
}

func TestLocalRevokeAllBreakGlass(t *testing.T) {
	p := testLocal(t)
	_ = p.Put("tnt", "a", "1")
	_ = p.Put("tnt", "b", "2")
	_ = p.Put("other", "a", "3")
	_, _ = p.MintLease("tnt", "agt", "db", time.Minute)
	_, _ = p.MintLease("other", "agt", "db", time.Minute)
	n, err := p.RevokeAll("tnt")
	if err != nil || n < 3 {
		t.Fatalf("break-glass must revoke tenant secrets+leases, got n=%d err=%v", n, err)
	}
	if _, err := p.Get("tnt", "a"); err == nil {
		t.Fatal("tenant secrets must be gone after break-glass")
	}
	if _, err := p.Get("other", "a"); err != nil {
		t.Fatal("other tenant must be untouched by break-glass")
	}
}

func TestLocalAuditCompleteness(t *testing.T) {
	p := testLocal(t)
	_ = p.Put("tnt", "tok", "v")
	_, _ = p.Get("tnt", "tok")
	_, _ = p.Get("tnt", "missing")
	_, _ = p.MintLease("tnt", "agt", "db", time.Minute)
	_, _ = p.Rotate("tnt", "tok")
	_ = p.Revoke("tnt", "nope")
	events := p.AuditLog()
	actions := map[string]bool{}
	for _, e := range events {
		actions[e.Action] = true
		if e.TenantID == "" || e.Provider != "local" || e.Decision == "" {
			t.Fatalf("audit event incomplete: %+v", e)
		}
		// Audit must never contain a secret value.
		if strings.Contains(e.Detail, "ghp_") || strings.Contains(e.Detail, "v1") {
			t.Fatalf("audit must never record a secret value: %+v", e)
		}
	}
	for _, want := range []string{"put", "get", "mint_lease", "rotate", "revoke"} {
		if !actions[want] {
			t.Fatalf("audit missing action %q, got %v", want, events)
		}
	}
}

func TestRegistryAndFreeOnlyProof(t *testing.T) {
	v, _ := vault.New(testKey)
	local := NewLocalVaultProvider(v)
	reg := NewRegistry("local", local)
	if _, err := reg.Default(); err != nil {
		t.Fatal(err)
	}
	if _, ok := reg.Get("infisical"); ok {
		t.Fatal("unregistered provider must not be found")
	}
	// Proof that no paid/enterprise-only backend is required: every
	// provider the platform ships is on the free/open-source list,
	// and the registry's default (local) needs no external service.
	free := FreeOpenSourceProviderNames()
	for _, name := range []string{"local", "infisical", "openbao", "cloud-aws", "cloud-gcp", "cloud-azure"} {
		found := false
		for _, f := range free {
			if f == name {
				found = true
			}
		}
		if !found {
			t.Fatalf("provider %q is not on the free/open-source list", name)
		}
	}
	for _, paid := range []string{"infisical-advanced", "vault-enterprise", "hashicorp-vault-enterprise"} {
		for _, f := range free {
			if f == paid {
				t.Fatalf("paid backend %q must never be on the free list", paid)
			}
		}
		if _, ok := reg.Get(paid); ok {
			t.Fatalf("paid backend %q must not be registered", paid)
		}
	}
	// Unknown default errors honestly.
	bad := NewRegistry("nope", local)
	if _, err := bad.Default(); err == nil {
		t.Fatal("unknown default provider must error")
	}
}
