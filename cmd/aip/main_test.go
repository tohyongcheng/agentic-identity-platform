package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
)

func TestClientDoAndHeaders(t *testing.T) {
	var gotKey, gotIdem string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey = r.Header.Get("X-AIP-Gateway-Key")
		gotIdem = r.Header.Get("Idempotency-Key")
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"ok":true}`))
	}))
	defer ts.Close()

	t.Setenv("AIP_SERVER_URL", ts.URL)
	t.Setenv("AIP_GATEWAY_KEY", "gw-test-key")
	t.Setenv("AIP_SESSION_FILE", filepath.Join(t.TempDir(), "session.json"))

	c, err := newClient()
	if err != nil {
		t.Fatal(err)
	}
	status, body, err := c.do("POST", "/v1/mint", map[string]any{"kind": "x"}, "key-123")
	if err != nil || status != 200 {
		t.Fatalf("do: status=%d err=%v body=%s", status, err, body)
	}
	if gotKey != "gw-test-key" {
		t.Fatalf("gateway key not sent: %q", gotKey)
	}
	if gotIdem != "key-123" {
		t.Fatalf("idempotency key not sent: %q", gotIdem)
	}
	var v map[string]any
	if err := json.Unmarshal(body, &v); err != nil || v["ok"] != true {
		t.Fatalf("bad body: %s", body)
	}
}

func TestLoginPersistsCookie(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "aip_session", Value: "sess-abc", Path: "/"})
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"user":{"id":"u1"}}`))
	}))
	defer ts.Close()

	dir := t.TempDir()
	t.Setenv("AIP_SERVER_URL", ts.URL)
	t.Setenv("AIP_SESSION_FILE", filepath.Join(dir, "session.json"))

	c, err := newClient()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmdLogin(c, []string{"--email", "admin@acme.example"}); err != nil {
		t.Fatalf("login: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "session.json"))
	if err != nil {
		t.Fatal(err)
	}
	var saved struct {
		Cookie *http.Cookie `json:"cookie"`
	}
	if err := json.Unmarshal(b, &saved); err != nil || saved.Cookie == nil || saved.Cookie.Value != "sess-abc" {
		t.Fatalf("session file missing cookie: %s", b)
	}
	if fi, _ := os.Stat(filepath.Join(dir, "session.json")); fi.Mode().Perm() != 0o600 {
		t.Fatalf("session file permissions %o, want 0600", fi.Mode().Perm())
	}
	// A fresh client restores the cookie for the same base URL.
	c2, err := newClient()
	if err != nil {
		t.Fatal(err)
	}
	var sent string
	ts2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ck, err := r.Cookie("aip_session"); err == nil {
			sent = ck.Value
		}
		w.Write([]byte(`{}`))
	}))
	defer ts2.Close()
	// The restored jar is keyed by the original base URL (ts.URL);
	// verify it by asking the jar directly.
	u, _ := url.Parse(ts.URL)
	for _, ck := range c2.http.Jar.Cookies(u) {
		if ck.Name == "aip_session" {
			sent = ck.Value
		}
	}
	if sent != "sess-abc" {
		t.Fatalf("restored client did not send the session cookie: %q", sent)
	}
}

func TestRunRejectsUnknownCommand(t *testing.T) {
	t.Setenv("AIP_SERVER_URL", "http://127.0.0.1:1")
	t.Setenv("AIP_SESSION_FILE", filepath.Join(t.TempDir(), "session.json"))
	if err := run([]string{"frobnicate"}); err == nil {
		t.Fatal("unknown command accepted")
	}
	if err := run(nil); err == nil {
		t.Fatal("empty args accepted")
	}
}
