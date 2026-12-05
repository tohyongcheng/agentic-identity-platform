package oauthproviders

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestRevokeGitHub: DELETE the app token endpoint with Basic auth
// and {"access_token": refresh}; 204 = revoked, 404 = already revoked.
func TestRevokeGitHub(t *testing.T) {
	var gotMethod, gotAuth, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		u, p, _ := r.BasicAuth()
		gotAuth = u + ":" + p
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		if strings.HasSuffix(r.URL.Path, "/already") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	p := NewGitHub("cid", "csecret", "")
	p.RevokeURL = srv.URL + "/applications/cid/token"
	if err := p.Revoke("refresh-abc"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if gotMethod != http.MethodDelete || gotAuth != "cid:csecret" {
		t.Fatalf("method=%s auth=%s", gotMethod, gotAuth)
	}
	var body map[string]string
	if err := json.Unmarshal([]byte(gotBody), &body); err != nil || body["access_token"] != "refresh-abc" {
		t.Fatalf("body=%s", gotBody)
	}
	// 404 (already revoked) is success — the desired end state holds.
	p.RevokeURL = srv.URL + "/already"
	if err := p.Revoke("refresh-abc"); err != nil {
		t.Fatalf("404 revoke should succeed: %v", err)
	}
	// Missing credentials and empty token are errors, not silent skips.
	if err := NewGitHub("", "", "").Revoke("x"); err == nil {
		t.Fatal("unconfigured provider revoke should error")
	}
	if err := p.Revoke(""); err == nil {
		t.Fatal("empty refresh revoke should error")
	}
}

// TestRevokeGoogle: POST form token=<refresh> to the revoke endpoint.
func TestRevokeGoogle(t *testing.T) {
	var gotToken string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		gotToken = r.Form.Get("token")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	p := NewGoogle("cid", "csecret", "")
	p.RevokeURL = srv.URL
	if err := p.Revoke("google-refresh-1"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if gotToken != "google-refresh-1" {
		t.Fatalf("token=%q", gotToken)
	}
}

// TestRevokeSlack: POST form token=<refresh>; ok:true = revoked,
// ok:false (or non-200) = error.
func TestRevokeSlack(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		if r.Form.Get("token") == "bad" {
			_, _ = w.Write([]byte(`{"ok":false,"error":"invalid_auth"}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	p := NewSlack("cid", "csecret", "")
	p.RevokeURL = srv.URL
	if err := p.Revoke("slack-refresh-1"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if err := p.Revoke("bad"); err == nil || !strings.Contains(err.Error(), "invalid_auth") {
		t.Fatalf("expected invalid_auth error, got %v", err)
	}
}
