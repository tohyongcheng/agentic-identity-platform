package gateway

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/tohyongcheng/agentic-identity-platform/internal/proof"
)

func TestCallCheckedWithProofAllowsValidProof(t *testing.T) {
	var gotAuth string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.Write([]byte("ok"))
	}))
	defer upstream.Close()
	d, err := proof.NewDPoP()
	if err != nil {
		t.Fatal(err)
	}
	token := "tok-abc"
	pt, err := d.Issue(proof.Claims{Method: "GET", URL: upstream.URL + "/x", AccessTokenHash: proof.AccessTokenHash(token)})
	if err != nil {
		t.Fatal(err)
	}
	status, body, err := CallCheckedWithProof(context.Background(), nil, http.DefaultClient, "GET", upstream.URL+"/x", hostOfTestURL(t, upstream.URL), token, "oa_cred_demo_xxx", pt, d)
	if err != nil {
		t.Fatalf("valid proof should allow the call: %v", err)
	}
	if status != 200 || string(body) != "ok" || gotAuth != "Bearer "+token {
		t.Fatalf("call wrong: status=%d body=%q auth=%q", status, body, gotAuth)
	}
}

func TestCallCheckedWithProofRejectsStolenToken(t *testing.T) {
	called := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.Write([]byte("ok"))
	}))
	defer upstream.Close()
	d, _ := proof.NewDPoP()
	// Proof bound to the original token; attacker presents a
	// different (stolen) token with the same proof.
	pt, _ := d.Issue(proof.Claims{Method: "GET", URL: upstream.URL + "/x", AccessTokenHash: proof.AccessTokenHash("tok-original")})
	_, _, err := CallCheckedWithProof(context.Background(), nil, http.DefaultClient, "GET", upstream.URL+"/x", hostOfTestURL(t, upstream.URL), "tok-stolen", "oa_cred_demo_xxx", pt, d)
	if err == nil {
		t.Fatal("proof bound to another token must be rejected")
	}
	if called {
		t.Fatal("upstream must NOT be called when proof verification fails — the token must never be sent")
	}
}

func TestCallCheckedWithProofRejectsReplay(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}))
	defer upstream.Close()
	d, _ := proof.NewDPoP()
	token := "tok-abc"
	pt, _ := d.Issue(proof.Claims{Method: "GET", URL: upstream.URL + "/x", AccessTokenHash: proof.AccessTokenHash(token)})
	host := hostOfTestURL(t, upstream.URL)
	if _, _, err := CallCheckedWithProof(context.Background(), nil, http.DefaultClient, "GET", upstream.URL+"/x", host, token, "oa_cred_demo_xxx", pt, d); err != nil {
		t.Fatalf("first use rejected: %v", err)
	}
	if _, _, err := CallCheckedWithProof(context.Background(), nil, http.DefaultClient, "GET", upstream.URL+"/x", host, token, "oa_cred_demo_xxx", pt, d); err == nil {
		t.Fatal("replayed proof must be rejected")
	}
}

func TestCallCheckedWithProofRejectsWrongMethod(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}))
	defer upstream.Close()
	d, _ := proof.NewDPoP()
	token := "tok-abc"
	pt, _ := d.Issue(proof.Claims{Method: "GET", URL: upstream.URL + "/x", AccessTokenHash: proof.AccessTokenHash(token)})
	if _, _, err := CallCheckedWithProof(context.Background(), nil, http.DefaultClient, "POST", upstream.URL+"/x", hostOfTestURL(t, upstream.URL), token, "oa_cred_demo_xxx", pt, d); err == nil {
		t.Fatal("proof for GET must not verify a POST")
	}
}

func hostOfTestURL(t *testing.T, raw string) string {
	t.Helper()
	// httptest URLs are http://127.0.0.1:port — the audience is
	// the host part, which CallChecked matches exactly.
	return hostOf(raw)
}
