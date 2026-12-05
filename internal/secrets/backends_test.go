package secrets

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// mockInfisical mimics the free-core Infisical API used by the provider.
func mockInfisical(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok-123" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/v3/secrets/raw") && r.Method == http.MethodGet {
			if r.URL.Query().Get("secretName") == "missing" {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"secret": map[string]any{"secretValue": "infisical-value-1", "version": 3},
			})
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/v3/secrets/raw/") && r.Method == http.MethodPatch {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
			return
		}
		http.NotFound(w, r)
	}))
}

func TestInfisicalGet(t *testing.T) {
	srv := mockInfisical(t)
	defer srv.Close()
	p := NewInfisicalProvider(srv.URL, "tok-123", "proj-1", "prod")
	p.HTTPClient = srv.Client()
	s, err := p.Get("tnt", "api-key")
	if err != nil || s.Value != "infisical-value-1" || s.Version != 3 {
		t.Fatalf("get: %+v %v", s, err)
	}
	if _, err := p.Get("tnt", "missing"); err == nil {
		t.Fatal("missing secret must error")
	}
}

func TestInfisicalNotConfigured(t *testing.T) {
	p := NewInfisicalProvider("", "", "", "")
	if _, err := p.Get("tnt", "x"); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Fatalf("unconfigured provider must fail clearly, got %v", err)
	}
}

func TestInfisicalWrongToken(t *testing.T) {
	srv := mockInfisical(t)
	defer srv.Close()
	p := NewInfisicalProvider(srv.URL, "wrong-token", "proj-1", "prod")
	p.HTTPClient = srv.Client()
	if _, err := p.Get("tnt", "api-key"); err == nil {
		t.Fatal("wrong token must fail")
	}
}

func TestInfisicalRotateAndLease(t *testing.T) {
	srv := mockInfisical(t)
	defer srv.Close()
	p := NewInfisicalProvider(srv.URL, "tok-123", "proj-1", "prod")
	p.HTTPClient = srv.Client()
	rot, err := p.Rotate("tnt", "api-key")
	if err != nil || rot.Value == "" || rot.Value == "infisical-value-1" {
		t.Fatalf("rotate must mint a new value: %+v %v", rot, err)
	}
	l, err := p.MintLease("tnt", "agt", "db", 5*time.Minute)
	if err != nil || l.Value == "" {
		t.Fatalf("mint lease: %v", err)
	}
	if err := p.Revoke("tnt", l.ID); err != nil {
		t.Fatal(err)
	}
	if !p.leases[l.ID].Revoked {
		t.Fatal("revoked lease must be marked revoked")
	}
	// Audit must record the operations, without values.
	for _, e := range p.AuditLog() {
		if strings.Contains(e.Detail, "infisical-value") {
			t.Fatalf("audit must not contain a secret value: %+v", e)
		}
	}
}

func TestInfisicalRevokeAll(t *testing.T) {
	srv := mockInfisical(t)
	defer srv.Close()
	p := NewInfisicalProvider(srv.URL, "tok-123", "proj-1", "prod")
	p.HTTPClient = srv.Client()
	_, _ = p.MintLease("tnt", "agt", "db", time.Minute)
	_, _ = p.MintLease("other", "agt", "db", time.Minute)
	n, err := p.RevokeAll("tnt")
	if err != nil || n != 1 {
		t.Fatalf("revoke-all must affect only the tenant's leases: n=%d err=%v", n, err)
	}
}

// mockOpenBao mimics the OpenBao KV v2 + dynamic engine API.
func mockOpenBao(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != "bao-tok" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		switch {
		case strings.HasPrefix(r.URL.Path, "/v1/secret/data/tenants/tnt/missing"):
			http.NotFound(w, r)
		case strings.HasPrefix(r.URL.Path, "/v1/secret/data/"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"data": map[string]any{"value": "openbao-value-1"}},
			})
		case strings.HasPrefix(r.URL.Path, "/v1/database/creds/"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"lease_id": "database/creds/readonly/abc123", "lease_duration": 3600,
				"data": map[string]any{"username": "v-user", "password": "dyn-pass-1"},
			})
		case r.URL.Path == "/v1/secret/data/tenants/tnt/api-key" && r.Method == http.MethodPost:
			w.WriteHeader(http.StatusNoContent)
		case r.URL.Path == "/sys/leases/revoke":
			w.WriteHeader(http.StatusNoContent)
		default:
			// KV write (POST to /v1/secret/data/...) — accept.
			if r.Method == http.MethodPost {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			http.NotFound(w, r)
		}
	}))
}

func TestOpenBaoGet(t *testing.T) {
	srv := mockOpenBao(t)
	defer srv.Close()
	p := NewOpenBaoProvider(srv.URL, "bao-tok")
	p.HTTPClient = srv.Client()
	s, err := p.Get("tnt", "api-key")
	if err != nil || s.Value != "openbao-value-1" {
		t.Fatalf("get: %+v %v", s, err)
	}
	if _, err := p.Get("tnt", "missing"); err == nil {
		t.Fatal("missing secret must error")
	}
}

func TestOpenBaoNotConfigured(t *testing.T) {
	p := NewOpenBaoProvider("", "")
	if _, err := p.Get("tnt", "x"); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Fatalf("unconfigured provider must fail clearly, got %v", err)
	}
}

func TestOpenBaoDynamicLease(t *testing.T) {
	srv := mockOpenBao(t)
	defer srv.Close()
	p := NewOpenBaoProvider(srv.URL, "bao-tok")
	p.HTTPClient = srv.Client()
	p.DynamicMount = "database"
	l, err := p.MintLease("tnt", "agt", "readonly", 0)
	if err != nil {
		t.Fatal(err)
	}
	// True dynamic credential: lease id comes from the server, value
	// is the dynamic password, expiry is the server lease duration.
	if l.ID != "database/creds/readonly/abc123" || l.Value != "dyn-pass-1" {
		t.Fatalf("dynamic lease wrong: %+v", l)
	}
	if l.ExpiresAt.Sub(time.Now()) > 61*time.Minute || l.ExpiresAt.Sub(time.Now()) < 59*time.Minute {
		t.Fatalf("dynamic lease TTL must be the server's 3600s, got %v", l.ExpiresAt.Sub(time.Now()))
	}
	if err := p.Revoke("tnt", l.ID); err != nil {
		t.Fatalf("revoke dynamic lease: %v", err)
	}
	if !p.leases[l.ID].Revoked {
		t.Fatal("revoked lease must be marked revoked")
	}
}

func TestOpenBaoRotate(t *testing.T) {
	srv := mockOpenBao(t)
	defer srv.Close()
	p := NewOpenBaoProvider(srv.URL, "bao-tok")
	p.HTTPClient = srv.Client()
	rot, err := p.Rotate("tnt", "api-key")
	if err != nil || rot.Value == "" {
		t.Fatalf("rotate: %+v %v", rot, err)
	}
}

func TestOpenBaoNamespaceHeader(t *testing.T) {
	var gotNS string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotNS = r.Header.Get("X-Vault-Namespace")
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"data": map[string]any{"value": "v"}}})
	}))
	defer srv.Close()
	p := NewOpenBaoProvider(srv.URL, "bao-tok")
	p.HTTPClient = srv.Client()
	p.Namespace = "tenants/tnt"
	if _, err := p.Get("tnt", "api-key"); err != nil {
		t.Fatal(err)
	}
	if gotNS != "tenants/tnt" {
		t.Fatalf("namespace header must be sent, got %q", gotNS)
	}
}
