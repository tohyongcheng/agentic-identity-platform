package api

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

	"github.com/tohyongcheng/agentic-identity-platform/internal/idpcaep"
)

// TestReceiveIdPSignal: a valid Entra SET revokes the matched user;
// an unknown subject is accepted-but-not-applied; unconfigured
// providers and bad SETs are refused.
func TestReceiveIdPSignal(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	n := base64.RawURLEncoding.EncodeToString(priv.PublicKey.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.PublicKey.E)).Bytes())
	jwks, _ := json.Marshal(map[string]any{"keys": []map[string]any{
		{"kid": "key-1", "kty": "RSA", "n": n, "e": e},
	}})
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(jwks)
	}))
	defer jwksSrv.Close()
	sign := func(iss, eventType, sub string, sessionID string) string {
		body := map[string]any{"subject": map[string]any{"format": "iss_sub", "iss": iss, "sub": sub}}
		if sessionID != "" {
			body["session_id"] = sessionID
		}
		claims := map[string]any{
			"iss": iss, "aud": "aip", "iat": time.Now().Unix(),
			"exp": time.Now().Add(time.Hour).Unix(), "jti": "set-1",
			"events": map[string]any{eventType: body},
		}
		header, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "key-1", "typ": "secevent+jwt"})
		payload, _ := json.Marshal(claims)
		unsigned := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
		h := sha256.Sum256([]byte(unsigned))
		sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, h[:])
		if err != nil {
			t.Fatal(err)
		}
		return unsigned + "." + base64.RawURLEncoding.EncodeToString(sig)
	}
	post := func(srv *Server, provider, set string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/v1/signals/idp/"+provider, strings.NewReader(set))
		rec := httptest.NewRecorder()
		mux := http.NewServeMux()
		srv.Routes(mux)
		mux.ServeHTTP(rec, req)
		return rec
	}

	srv, db := testServer(t)
	db.Users["usr-user1"].Subject = "entra-sub-1"
	prof := idpcaep.Profile{Name: "entra", Issuer: "https://login.microsoftonline.com/tenant-1/v2.0",
		JWKSURL: jwksSrv.URL, AllowedEvents: map[string]bool{
			idpcaep.EventSessionRevoked: true, idpcaep.EventTokenClaimsChange: true, idpcaep.EventCredentialChange: true,
		}}
	srv.IdPCAEP = map[string]*idpcaep.Verifier{"entra": idpcaep.NewVerifier(prof)}

	// 1. Valid SET for a known subject revokes the user's grant.
	set := sign("https://login.microsoftonline.com/tenant-1/v2.0", idpcaep.EventTokenClaimsChange, "entra-sub-1", "")
	rec := post(srv, "entra", set)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("valid SET: status %d body %s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	_ = json.NewDecoder(rec.Body).Decode(&out)
	if out["applied"] != true {
		t.Fatalf("expected applied=true, body %s", rec.Body.String())
	}
	if g, _ := db.Grant("grt"); !g.Revoked {
		t.Fatal("grant grt should be revoked by the IdP signal")
	}

	// 2. Unknown subject: accepted but not applied.
	set2 := sign("https://login.microsoftonline.com/tenant-1/v2.0", idpcaep.EventCredentialChange, "entra-sub-unknown", "")
	rec = post(srv, "entra", set2)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("unknown subject: status %d", rec.Code)
	}
	_ = json.NewDecoder(rec.Body).Decode(&out)
	if out["applied"] != false {
		t.Fatalf("expected applied=false for unknown subject, got %v", out)
	}

	// 3. Session event with a session id revokes that session.
	set3 := sign("https://login.microsoftonline.com/tenant-1/v2.0", idpcaep.EventSessionRevoked, "entra-sub-1", "ses")
	rec = post(srv, "entra", set3)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("session SET: status %d body %s", rec.Code, rec.Body.String())
	}
	_ = json.NewDecoder(rec.Body).Decode(&out)
	if out["applied"] != true || out["subject"] != "session:ses" {
		t.Fatalf("expected session revoke applied, got %v", out)
	}
	if s, ok := db.Sessions["ses"]; !ok || !s.Revoked {
		t.Fatalf("session ses should be revoked, got %+v", s)
	}

	// 4. Unconfigured provider refuses everything.
	rec = post(srv, "okta", set)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unconfigured provider: status %d, want 401", rec.Code)
	}

	// 5. A tampered SET is refused.
	rec = post(srv, "entra", set[:len(set)-4]+"AAAA")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("tampered SET: status %d, want 401", rec.Code)
	}
}
