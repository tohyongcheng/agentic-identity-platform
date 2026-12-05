package idpcaep

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// testKey holds an RSA keypair and a JWKS server serving its public key.
type testKey struct {
	priv    *rsa.PrivateKey
	kid     string
	fetches *int
	server  *httptest.Server
}

func newTestKey(t *testing.T) *testKey {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	fetches := 0
	k := &testKey{priv: priv, kid: "key-1", fetches: &fetches}
	n := base64.RawURLEncoding.EncodeToString(priv.PublicKey.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.PublicKey.E)).Bytes())
	jwks, _ := json.Marshal(map[string]any{"keys": []map[string]any{
		{"kid": "key-1", "kty": "RSA", "n": n, "e": e},
	}})
	k.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwks)
	}))
	return k
}

// signSET builds an RS256 SET for the given issuer/event/subject.
func (k *testKey) signSET(t *testing.T, iss, eventType, sub string, extra map[string]any) string {
	t.Helper()
	subject := map[string]any{"format": "iss_sub", "iss": iss, "sub": sub}
	if extra != nil {
		for key, val := range extra {
			subject[key] = val
		}
	}
	body := map[string]any{"subject": subject}
	events := map[string]any{eventType: body}
	claims := map[string]any{
		"iss": iss, "aud": "aip", "iat": time.Now().Unix(),
		"exp": time.Now().Add(time.Hour).Unix(), "jti": "set-1",
		"events": events,
	}
	return k.signClaims(t, claims, "key-1", "RS256")
}

func (k *testKey) signClaims(t *testing.T, claims map[string]any, kid, alg string) string {
	t.Helper()
	header, _ := json.Marshal(map[string]string{"alg": alg, "kid": kid, "typ": "secevent+jwt"})
	payload, _ := json.Marshal(claims)
	unsigned := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	h := sha256.Sum256([]byte(unsigned))
	sig, err := rsa.SignPKCS1v15(rand.Reader, k.priv, crypto.SHA256, h[:])
	if err != nil {
		t.Fatal(err)
	}
	return unsigned + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func testProfile(k *testKey) Profile {
	return Profile{
		Name: "entra", Issuer: "https://login.microsoftonline.com/tenant-1/v2.0",
		JWKSURL: k.server.URL,
		AllowedEvents: map[string]bool{
			EventSessionRevoked: true, EventTokenClaimsChange: true, EventCredentialChange: true,
		},
	}
}

func TestVerifySETValid(t *testing.T) {
	k := newTestKey(t)
	defer k.server.Close()
	v := NewVerifier(testProfile(k))
	ev, err := v.VerifySET(k.signSET(t, "https://login.microsoftonline.com/tenant-1/v2.0", EventTokenClaimsChange, "entra-sub-1", nil))
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if ev.Type != EventTokenClaimsChange || ev.SubjectID != "entra-sub-1" || ev.Kind() != "user" {
		t.Fatalf("unexpected event %+v", ev)
	}
	// JWKS was fetched once and cached: a second verification does
	// not refetch.
	if _, err := v.VerifySET(k.signSET(t, "https://login.microsoftonline.com/tenant-1/v2.0", EventSessionRevoked, "entra-sub-1", nil)); err != nil {
		t.Fatalf("second verify: %v", err)
	}
	if *k.fetches != 1 {
		t.Fatalf("JWKS fetched %d times, want 1 (cached)", *k.fetches)
	}
}

// TestVerifySETSessionIDBody covers the session_id in the event body
func TestVerifySETSessionIDBody(t *testing.T) {
	k := newTestKey(t)
	defer k.server.Close()
	v := NewVerifier(testProfile(k))
	claims := map[string]any{
		"iss": "https://login.microsoftonline.com/tenant-1/v2.0", "aud": "aip",
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(), "jti": "set-2",
		"events": map[string]any{EventSessionRevoked: map[string]any{
			"subject":    map[string]any{"format": "iss_sub", "iss": "https://login.microsoftonline.com/tenant-1/v2.0", "sub": "entra-sub-1"},
			"session_id": "ses-9",
		}},
	}
	ev, err := v.VerifySET(k.signClaims(t, claims, "key-1", "RS256"))
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if ev.Kind() != "session" || ev.SessionID != "ses-9" || ev.Subject() != "ses-9" {
		t.Fatalf("unexpected event %+v", ev)
	}
}

func TestVerifySETRejects(t *testing.T) {
	k := newTestKey(t)
	defer k.server.Close()
	v := NewVerifier(testProfile(k))
	iss := "https://login.microsoftonline.com/tenant-1/v2.0"

	cases := map[string]string{
		"wrong issuer":     k.signSET(t, "https://evil.example/", EventTokenClaimsChange, "x", nil),
		"unknown event":    k.signSET(t, iss, "https://schemas.openid.net/secevent/caep/event-type/nope", "x", nil),
		"tampered payload": k.signSET(t, iss, EventTokenClaimsChange, "x", nil)[:len(k.signSET(t, iss, EventTokenClaimsChange, "x", nil))-4] + "AAAA",
		"expired": func() string {
			claims := map[string]any{
				"iss": iss, "aud": "aip", "iat": time.Now().Add(-2 * time.Hour).Unix(),
				"exp": time.Now().Add(-time.Hour).Unix(), "jti": "set-exp",
				"events": map[string]any{EventTokenClaimsChange: map[string]any{
					"subject": map[string]any{"format": "iss_sub", "sub": "x"}}},
			}
			return k.signClaims(t, claims, "key-1", "RS256")
		}(),
		"wrong alg": func() string {
			// Same payload, header claims HS256 — rejected before
			// any signature check.
			claims := map[string]any{
				"iss": iss, "aud": "aip", "iat": time.Now().Unix(),
				"exp": time.Now().Add(time.Hour).Unix(), "jti": "set-alg",
				"events": map[string]any{EventTokenClaimsChange: map[string]any{
					"subject": map[string]any{"format": "iss_sub", "sub": "x"}}},
			}
			return k.signClaims(t, claims, "key-1", "HS256")
		}(),
		"unknown kid": func() string {
			claims := map[string]any{
				"iss": iss, "aud": "aip", "iat": time.Now().Unix(),
				"exp": time.Now().Add(time.Hour).Unix(), "jti": "set-kid",
				"events": map[string]any{EventTokenClaimsChange: map[string]any{
					"subject": map[string]any{"format": "iss_sub", "sub": "x"}}},
			}
			return k.signClaims(t, claims, "key-zzz", "RS256")
		}(),
		"malformed": "not.a.set",
	}
	for name, set := range cases {
		if _, err := v.VerifySET(set); err == nil {
			t.Errorf("%s: expected rejection, got none", name)
		} else if !strings.Contains(err.Error(), "idpcaep") {
			t.Errorf("%s: error should be namespaced: %v", name, err)
		}
	}
}

func TestDefaultProfiles(t *testing.T) {
	profs := DefaultProfiles("tenant-1", "idp.example.com")
	names := map[string]bool{}
	for _, p := range profs {
		names[p.Name] = true
	}
	for _, want := range []string{"entra", "okta", "google"} {
		if !names[want] {
			t.Errorf("missing profile %s", want)
		}
	}
	if len(DefaultProfiles("", "")) != 1 {
		t.Fatal("without tenant/domain only the google profile should exist")
	}
}
