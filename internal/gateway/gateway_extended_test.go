package gateway

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRedactMultipleOccurrences(t *testing.T) {
	body := "token=abc123 and again abc123 and header abc123"
	if got := Redact(body, "abc123", "oa_cred_demo_xxx"); got != "token=oa_cred_demo_xxx and again oa_cred_demo_xxx and header oa_cred_demo_xxx" {
		t.Fatalf("redact all occurrences: %q", got)
	}
}

func TestRedactNoopCases(t *testing.T) {
	if got := Redact("nothing here", "", "oa_cred_demo_xxx"); got != "nothing here" {
		t.Fatal("empty token must not alter body")
	}
	if got := Redact("already placeholder", "oa_cred_demo_xxx", "oa_cred_demo_xxx"); got != "already placeholder" {
		t.Fatal("token == placeholder must not alter body")
	}
	if got := Redact("abc", "abc", "oa_cred_demo_xxx"); got != "oa_cred_demo_xxx" {
		t.Fatalf("exact token must be replaced, got %q", got)
	}
}

// TestCallCheckedDestinationBinding is the core gateway guarantee:
// a token is injected only for its granted audience.
func TestCallCheckedDestinationBinding(t *testing.T) {
	var gotAuth string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		fmt.Fprint(w, "ok")
	}))
	defer up.Close()

	// The httptest host is 127.0.0.1 — grant that as the audience.
	_, body, err := CallChecked(up.Client(), "GET", up.URL, "127.0.0.1", "tok-1", "oa_cred_demo_xxx")
	if err != nil || string(body) != "ok" || gotAuth != "Bearer tok-1" {
		t.Fatalf("allowed destination should inject: err=%v body=%q auth=%q", err, body, gotAuth)
	}

	// Wrong audience: must fail BEFORE any upstream call, so the token
	// is never sent to the wrong host.
	gotAuth = ""
	_, _, err = CallChecked(up.Client(), "GET", up.URL, "api.github.com", "tok-1", "oa_cred_demo_xxx")
	if err == nil || !strings.Contains(err.Error(), "not the granted audience") {
		t.Fatalf("wrong audience must be denied, got %v", err)
	}
	if gotAuth != "" {
		t.Fatal("token must not be sent to a non-granted destination")
	}

	// Subdomain of the granted audience is allowed.
	_, _, err = CallChecked(up.Client(), "GET", "https://sub.api.github.com/x", "api.github.com", "tok-1", "oa_cred_demo_xxx")
	// The upstream does not exist, so an error is expected — but it must
	// be a network error, not a destination denial.
	if err != nil && strings.Contains(err.Error(), "not the granted audience") {
		t.Fatalf("subdomain of audience must be allowed, got %v", err)
	}

	// Suffix trick: api.github.com.evil.example is NOT api.github.com.
	_, _, err = CallChecked(up.Client(), "GET", "https://api.github.com.evil.example/x", "api.github.com", "tok-1", "oa_cred_demo_xxx")
	if err == nil || !strings.Contains(err.Error(), "not the granted audience") {
		t.Fatalf("suffix trick must be denied, got %v", err)
	}

	// Invalid URL.
	if _, _, err := CallChecked(up.Client(), "GET", "://bad", "api.github.com", "tok-1", "x"); err == nil {
		t.Fatal("invalid URL must error")
	}
}

// TestCallRawIsUnbound documents the boundary honestly: the raw Call
// helper does not know the granted audience, so it must only ever be
// called after a policy + destination check (CallChecked does both).
// This test pins that Call itself does not enforce a destination.
func TestCallRawIsUnbound(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer up.Close()
	if _, _, err := Call(up.Client(), "GET", up.URL, "tok-1", "oa_cred_demo_xxx"); err != nil {
		t.Fatalf("raw Call should succeed (unbound by design): %v", err)
	}
}

func TestCallUpstreamError(t *testing.T) {
	// Unreachable upstream must surface as an error, not a redacted 200.
	if _, _, err := Call(http.DefaultClient, "GET", "http://127.0.0.1:1/x", "tok", "ph"); err == nil {
		t.Fatal("unreachable upstream must error")
	}
}

func TestCallRedactsTokenInResponseBody(t *testing.T) {
	token := "secret-token-xyz"
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Echo the token back in a JSON body, as a leaky upstream would.
		fmt.Fprintf(w, `{"echo": "%s", "again": "%s"}`, token, token)
	}))
	defer up.Close()
	_, body, err := Call(up.Client(), "GET", up.URL, token, "oa_cred_demo_xxx")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), token) {
		t.Fatalf("response must not contain the real token: %s", body)
	}
	if !strings.Contains(string(body), "oa_cred_demo_xxx") {
		t.Fatalf("response must contain the placeholder: %s", body)
	}
}
