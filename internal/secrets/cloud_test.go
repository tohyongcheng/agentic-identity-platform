package secrets

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCloudGetViaWorkloadIdentity(t *testing.T) {
	// Mock fetcher: stands in for the real cloud API call. It must
	// receive the workload token and a tenant-scoped secret name.
	var gotToken, gotName string
	fetch := func(tok, name string) (string, error) {
		gotToken, gotName = tok, name
		if name == "tenants/tnt/missing" {
			return "", ErrNotFound
		}
		return "cloud-value-1", nil
	}
	p := NewCloudProvider("aws", EnvFileIdentity{EnvVar: "TEST_AIP_TOKEN_FILE", Label: "irsa"}, fetch)
	// Token file with the workload token.
	f := filepath.Join(t.TempDir(), "token")
	_ = os.WriteFile(f, []byte("workload-token-abc\n"), 0o600)
	t.Setenv("TEST_AIP_TOKEN_FILE", f)

	s, err := p.Get("tnt", "db-password")
	if err != nil || s.Value != "cloud-value-1" {
		t.Fatalf("get: %+v %v", s, err)
	}
	if gotToken != "workload-token-abc" {
		t.Fatalf("fetcher must receive the workload token, got %q", gotToken)
	}
	if gotName != "tenants/tnt/db-password" {
		t.Fatalf("secret name must be tenant-scoped, got %q", gotName)
	}
	if _, err := p.Get("tnt", "missing"); err == nil {
		t.Fatal("missing secret must error")
	}
}

func TestCloudNotConfigured(t *testing.T) {
	p := NewCloudProvider("gcp", nil, nil)
	if _, err := p.Get("tnt", "x"); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Fatalf("unconfigured cloud provider must fail clearly, got %v", err)
	}
}

func TestCloudWorkloadIdentityMissing(t *testing.T) {
	p := NewCloudProvider("aws", EnvFileIdentity{EnvVar: "TEST_AIP_TOKEN_FILE_MISSING", Label: "irsa"},
		func(string, string) (string, error) { return "v", nil })
	t.Setenv("TEST_AIP_TOKEN_FILE_MISSING", "")
	if _, err := p.Get("tnt", "x"); err == nil || !strings.Contains(err.Error(), "workload identity") {
		t.Fatalf("missing workload identity must fail clearly, got %v", err)
	}
}

func TestMetadataIdentity(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("metadata-token-1"))
	}))
	defer srv.Close()
	id := MetadataIdentity{URL: srv.URL, Label: "gce-metadata", HTTPClient: srv.Client()}
	tok, err := id.Token()
	if err != nil || tok != "metadata-token-1" {
		t.Fatalf("metadata token: %q %v", tok, err)
	}
	bad := MetadataIdentity{URL: srv.URL + "/404", Label: "x", HTTPClient: srv.Client()}
	// The test server returns 200 for any path; use a closed server instead.
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer srv2.Close()
	bad2 := MetadataIdentity{URL: srv2.URL, Label: "x", HTTPClient: srv2.Client()}
	if _, err := bad2.Token(); err == nil {
		t.Fatal("non-200 metadata response must error")
	}
	_ = bad
}

func TestCloudRotateIsHonest(t *testing.T) {
	p := NewCloudProvider("azure", EnvFileIdentity{EnvVar: "X", Label: "msi"},
		func(string, string) (string, error) { return "v", nil })
	// Cloud rotation is NOT faked: the read-only fetcher cannot rotate,
	// and the method must say so instead of pretending success.
	if _, err := p.Rotate("tnt", "x"); err == nil || !strings.Contains(err.Error(), "not implemented") {
		t.Fatalf("cloud rotate must honestly report not-implemented, got %v", err)
	}
}

func TestCloudLeaseAndBreakGlass(t *testing.T) {
	p := NewCloudProvider("aws", EnvFileIdentity{EnvVar: "X", Label: "irsa"},
		func(string, string) (string, error) { return "v", nil })
	l, err := p.MintLease("tnt", "agt", "db", 5*time.Minute)
	if err != nil || !l.Live(time.Now()) {
		t.Fatalf("mint: %v", err)
	}
	n, err := p.RevokeAll("tnt")
	if err != nil || n != 1 {
		t.Fatalf("break-glass: n=%d err=%v", n, err)
	}
	if p.leases[l.ID].Live(time.Now()) {
		t.Fatal("lease must not be live after break-glass")
	}
}
