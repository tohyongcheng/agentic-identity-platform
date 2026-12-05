// Package auth implements human authentication: generic OIDC (Entra /
// Okta / Google as configurable providers) plus a local dev login that
// is ONLY enabled when AIP_DEV_LOGIN=true. Sessions are HMAC-signed
// cookies; RBAC roles are checked per route by the API layer.
package auth

import (
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
)

// Provider is a configured OIDC identity provider.
type Provider struct {
	Name         string // entra, okta, google, generic
	Issuer       string
	ClientID     string
	ClientSecret string
	RedirectURL  string
	// discovered
	AuthURL  string
	TokenURL string
	JWKSURL  string
}

// Discover fetches the OIDC discovery document.
func (p *Provider) Discover() error {
	resp, err := http.Get(strings.TrimSuffix(p.Issuer, "/") + "/.well-known/openid-configuration")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var doc struct {
		AuthorizationEndpoint string `json:"authorization_endpoint"`
		TokenEndpoint         string `json:"token_endpoint"`
		JWKSURI               string `json:"jwks_uri"`
		Issuer                string `json:"issuer"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return err
	}
	p.AuthURL, p.TokenURL, p.JWKSURL = doc.AuthorizationEndpoint, doc.TokenEndpoint, doc.JWKSURI
	return nil
}

// CodeChallengeS256 derives the PKCE S256 code_challenge from a verifier
// (RFC 7636 §4.2). The v0.1 API handler previously sent the raw verifier
// as the challenge while advertising S256 — that would fail (or be
// downgraded by) any conformant provider, and is fixed here.
func CodeChallengeS256(verifier string) string {
	h := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// AuthURLFor builds the authorization URL with PKCE (S256).
func (p *Provider) AuthURLFor(state, codeChallenge string) string {
	v := url.Values{}
	v.Set("client_id", p.ClientID)
	v.Set("response_type", "code")
	v.Set("scope", "openid email profile")
	v.Set("redirect_uri", p.RedirectURL)
	v.Set("state", state)
	v.Set("code_challenge", codeChallenge)
	v.Set("code_challenge_method", "S256")
	return p.AuthURL + "?" + v.Encode()
}

// ExchangeCode exchanges an authorization code for tokens and verifies
// the ID token (RS256, JWKS). Returns email, name, subject.
func (p *Provider) ExchangeCode(code, codeVerifier string) (email, name, sub string, err error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", p.RedirectURL)
	form.Set("client_id", p.ClientID)
	form.Set("client_secret", p.ClientSecret)
	form.Set("code_verifier", codeVerifier)
	resp, err := http.PostForm(p.TokenURL, form)
	if err != nil {
		return "", "", "", err
	}
	defer resp.Body.Close()
	var tok struct {
		IDToken string `json:"id_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tok); err != nil {
		return "", "", "", err
	}
	if tok.IDToken == "" {
		return "", "", "", errors.New("no id_token in token response")
	}
	return p.VerifyIDToken(tok.IDToken)
}

// VerifyIDToken verifies an RS256 ID token against the provider JWKS.
func (p *Provider) VerifyIDToken(idToken string) (email, name, sub string, err error) {
	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		return "", "", "", errors.New("malformed id_token")
	}
	hdrJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", "", "", err
	}
	var hdr struct {
		Kid string `json:"kid"`
		Alg string `json:"alg"`
	}
	if err := json.Unmarshal(hdrJSON, &hdr); err != nil {
		return "", "", "", err
	}
	if hdr.Alg != "RS256" {
		return "", "", "", fmt.Errorf("unsupported id_token alg %q", hdr.Alg)
	}
	// Fetch JWKS, find key by kid, verify signature.
	resp, err := http.Get(p.JWKSURL)
	if err != nil {
		return "", "", "", err
	}
	defer resp.Body.Close()
	var jwks struct {
		Keys []struct {
			Kid string `json:"kid"`
			Kty string `json:"kty"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&jwks); err != nil {
		return "", "", "", err
	}
	var pub *rsa.PublicKey
	for _, k := range jwks.Keys {
		if k.Kid != hdr.Kid {
			continue
		}
		nb, _ := base64.RawURLEncoding.DecodeString(k.N)
		eb, _ := base64.RawURLEncoding.DecodeString(k.E)
		pub = &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: int(new(big.Int).SetBytes(eb).Int64())}
	}
	if pub == nil {
		return "", "", "", errors.New("no matching JWKS key")
	}
	signingInput := parts[0] + "." + parts[1]
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return "", "", "", err
	}
	h := sha256.Sum256([]byte(signingInput))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, h[:], sig); err != nil {
		return "", "", "", fmt.Errorf("id_token signature invalid: %w", err)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", "", "", err
	}
	var claims struct {
		Sub   string `json:"sub"`
		Email string `json:"email"`
		Name  string `json:"name"`
		Iss   string `json:"iss"`
		Aud   any    `json:"aud"`
		Exp   int64  `json:"exp"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return "", "", "", err
	}
	if time.Now().Unix() > claims.Exp {
		return "", "", "", errors.New("id_token expired")
	}
	if claims.Iss != "" && claims.Iss != p.Issuer {
		return "", "", "", errors.New("id_token issuer mismatch")
	}
	// Audience must be this client. A token minted for another client
	// must never be accepted here (confused-deputy / token replay).
	// claims.Aud may be a string or a list of strings.
	if p.ClientID != "" {
		var auds []string
		switch a := claims.Aud.(type) {
		case string:
			auds = []string{a}
		case []any:
			for _, v := range a {
				if s, ok := v.(string); ok {
					auds = append(auds, s)
				}
			}
		}
		ok := false
		for _, a := range auds {
			if a == p.ClientID {
				ok = true
			}
		}
		if !ok {
			return "", "", "", errors.New("id_token audience mismatch")
		}
	}
	_ = pem.Decode // keep x509/pem imports referenced for future cert handling
	_ = x509.Certificate{}
	return claims.Email, claims.Name, claims.Sub, nil
}

// Sessions are HMAC-signed cookies: base64(userID|expiry|sig).
type SessionManager struct {
	secret []byte
}

func NewSessionManager(secret string) *SessionManager {
	if secret == "" {
		b := make([]byte, 32)
		rand.Read(b)
		secret = base64.StdEncoding.EncodeToString(b)
	}
	return &SessionManager{secret: []byte(secret)}
}

func (s *SessionManager) Issue(userID string, ttl time.Duration) string {
	exp := time.Now().Add(ttl).Unix()
	payload := fmt.Sprintf("%s|%d", userID, exp)
	mac := hmac.New(sha256.New, s.secret)
	mac.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString([]byte(payload + "|" + hexEncode(mac.Sum(nil))))
}

func hexEncode(b []byte) string {
	const hexdigits = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, v := range b {
		out[i*2] = hexdigits[v>>4]
		out[i*2+1] = hexdigits[v&0xf]
	}
	return string(out)
}

func (s *SessionManager) Verify(token string) (string, bool) {
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return "", false
	}
	parts := strings.Split(string(raw), "|")
	if len(parts) != 3 {
		return "", false
	}
	payload := parts[0] + "|" + parts[1]
	mac := hmac.New(sha256.New, s.secret)
	mac.Write([]byte(payload))
	if !hmac.Equal([]byte(hexEncode(mac.Sum(nil))), []byte(parts[2])) {
		return "", false
	}
	var exp int64
	fmt.Sscanf(parts[1], "%d", &exp)
	if time.Now().Unix() > exp {
		return "", false
	}
	return parts[0], true
}

func (s *SessionManager) SetCookie(w http.ResponseWriter, userID string) {
	http.SetCookie(w, &http.Cookie{Name: "aip_session", Value: s.Issue(userID, 8*time.Hour),
		Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode})
}

// CurrentUser resolves the session cookie to a user, or nil.
func (s *SessionManager) CurrentUser(r *http.Request, db store.Store) *store.User {
	c, err := r.Cookie("aip_session")
	if err != nil {
		return nil
	}
	uid, ok := s.Verify(c.Value)
	if !ok {
		return nil
	}
	u, _ := db.User(uid)
	return u
}

// RequireRole checks the caller's role is in the allowed set.
func RequireRole(u *store.User, roles ...store.Role) bool {
	if u == nil {
		return false
	}
	for _, r := range roles {
		if u.Role == r {
			return true
		}
	}
	return false
}
