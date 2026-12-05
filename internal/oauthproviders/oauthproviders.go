// Package oauthproviders implements real OAuth 2.0 providers (GitHub,
// Google, Slack) behind the broker.Provider interface.
//
// Each provider mints a short-lived access token from a stored refresh
// token (refresh-token grant) and can run the authorization-code flow
// to obtain a refresh token in the first place. The broker is the only
// caller of Mint; the API connect flow is the only caller of
// ExchangeCode. Neither ever returns a refresh token to an agent —
// the API encrypts it into a Connection immediately.
//
// This is stdlib only, no paid tiers, no vendor SDKs. TokenURL /
// AuthURL are exported fields so tests can point a provider at a
// local httptest server instead of the real provider; production
// constructors set the real endpoints. A provider with no client
// credentials configured is never registered (see cmd/server).
package oauthproviders

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Provider is a real OAuth 2.0 provider. It satisfies broker.Provider:
// Mint(refreshToken, scopes, audience) (accessToken, expiresIn, err).
type Provider struct {
	ProviderID   string // github | google | slack
	ClientID     string
	ClientSecret string // from env only, never logged, never returned
	RedirectURL  string
	TokenURL     string
	AuthURL      string
	// RevokeURL is the provider's token-revocation endpoint. Empty
	// means the provider default (GitHub derives it from ClientID);
	// tests point it at a local httptest server.
	RevokeURL  string
	Scopes     []string
	HTTPClient *http.Client
}

// Name satisfies the broker.Provider interface.
func (p *Provider) Name() string { return p.ProviderID }

func (p *Provider) httpClient() *http.Client {
	if p.HTTPClient != nil {
		return p.HTTPClient
	}
	return &http.Client{Timeout: 15 * time.Second}
}

// NewGitHub returns the GitHub OAuth provider.
// Scopes default to repo:read + read:user; override via Scopes.
func NewGitHub(clientID, clientSecret, redirectURL string) *Provider {
	return &Provider{
		ProviderID: "github", ClientID: clientID, ClientSecret: clientSecret, RedirectURL: redirectURL,
		TokenURL: "https://github.com/login/oauth/access_token",
		AuthURL:  "https://github.com/login/oauth/authorize",
		Scopes:   []string{"repo:read", "read:user"},
	}
}

// NewGoogle returns the Google OAuth provider. Scopes default to
// openid/email/profile; callers add API scopes (e.g. Gmail) via Scopes.
// access_type=offline + prompt=consent are requested so Google
// returns a refresh token on first authorisation.
func NewGoogle(clientID, clientSecret, redirectURL string) *Provider {
	return &Provider{
		ProviderID: "google", ClientID: clientID, ClientSecret: clientSecret, RedirectURL: redirectURL,
		TokenURL: "https://oauth2.googleapis.com/token",
		AuthURL:  "https://accounts.google.com/o/oauth2/v2/auth",
		Scopes:   []string{"openid", "email", "profile"},
	}
}

// NewSlack returns the Slack OAuth provider.
func NewSlack(clientID, clientSecret, redirectURL string) *Provider {
	return &Provider{
		ProviderID: "slack", ClientID: clientID, ClientSecret: clientSecret, RedirectURL: redirectURL,
		TokenURL: "https://slack.com/api/oauth.v2.access",
		AuthURL:  "https://slack.com/oauth/v2/authorize",
		Scopes:   []string{"channels:read", "chat:write"},
	}
}

func (p *Provider) postForm(form url.Values) (map[string]any, error) {
	if p.ClientID == "" || p.ClientSecret == "" {
		return nil, fmt.Errorf("oauth provider %s not configured: client credentials missing", p.ProviderID)
	}
	resp, err := p.httpClient().PostForm(p.TokenURL, form)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("oauth provider %s token endpoint returned %d: %s", p.ProviderID, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out map[string]any
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("oauth provider %s: invalid token response: %w", p.ProviderID, err)
	}
	if e, ok := out["error"].(string); ok && e != "" {
		return nil, fmt.Errorf("oauth provider %s: %s", p.ProviderID, e)
	}
	return out, nil
}

func strField(m map[string]any, k string) string {
	if s, ok := m[k].(string); ok {
		return s
	}
	return ""
}

func intField(m map[string]any, k string, def int) int {
	switch v := m[k].(type) {
	case float64:
		return int(v)
	case int:
		return v
	}
	return def
}

// Mint exchanges a refresh token for a short-lived access token
// (OAuth 2.0 refresh-token grant). The refresh token is never logged
// and never appears in the returned value or in any error.
func (p *Provider) Mint(refreshToken string, scopes []string, audience string) (string, int, error) {
	if refreshToken == "" {
		return "", 0, errors.New("no refresh token for provider " + p.ProviderID)
	}
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", refreshToken)
	form.Set("client_id", p.ClientID)
	form.Set("client_secret", p.ClientSecret)
	out, err := p.postForm(form)
	if err != nil {
		return "", 0, err
	}
	token := strField(out, "access_token")
	if token == "" {
		return "", 0, fmt.Errorf("oauth provider %s returned no access_token", p.ProviderID)
	}
	return token, intField(out, "expires_in", 3600), nil
}

// AuthURLFor builds the authorization URL for the code flow, with
// PKCE S256 (challenge supplied by the caller, see auth.CodeChallengeS256).
func (p *Provider) AuthURLFor(state, codeChallenge string, scopes []string) string {
	if len(scopes) == 0 {
		scopes = p.Scopes
	}
	v := url.Values{}
	v.Set("client_id", p.ClientID)
	v.Set("redirect_uri", p.RedirectURL)
	v.Set("response_type", "code")
	v.Set("scope", strings.Join(scopes, " "))
	v.Set("state", state)
	if codeChallenge != "" {
		v.Set("code_challenge", codeChallenge)
		v.Set("code_challenge_method", "S256")
	}
	if p.ProviderID == "google" {
		v.Set("access_type", "offline")
		v.Set("prompt", "consent")
	}
	return p.AuthURL + "?" + v.Encode()
}

// Revoke revokes a refresh token at the provider (v1.2, spec §11):
// after the broker revokes a grant locally, it also tells the
// provider the token is dead, so a stolen refresh token cannot be
// used to mint new access tokens. Best-effort by design — the
// caller audits the outcome and never fails the local revoke on a
// provider error. The refresh token is never logged.
//
// Endpoints (all free, no paid tier):
//   - GitHub: DELETE /applications/{client_id}/token (Basic auth
//     client_id:client_secret, body {"access_token": token}).
//     204/200 = revoked; 404 = already revoked / unknown token.
//   - Google: POST https://oauth2.googleapis.com/revoke
//     (form token=<refresh>). 200 = revoked.
//   - Slack: POST https://slack.com/api/auth.revoke
//     (form token=<refresh>). JSON {"ok": true} = revoked.
func (p *Provider) Revoke(refreshToken string) error {
	if refreshToken == "" {
		return errors.New("oauth provider " + p.ProviderID + ": no refresh token to revoke")
	}
	if p.ClientID == "" || p.ClientSecret == "" {
		return fmt.Errorf("oauth provider %s not configured: client credentials missing", p.ProviderID)
	}
	switch p.ProviderID {
	case "github":
		u := p.RevokeURL
		if u == "" {
			u = fmt.Sprintf("https://api.github.com/applications/%s/token", p.ClientID)
		}
		body, _ := json.Marshal(map[string]string{"access_token": refreshToken})
		req, err := http.NewRequest(http.MethodDelete, u, strings.NewReader(string(body)))
		if err != nil {
			return err
		}
		req.SetBasicAuth(p.ClientID, p.ClientSecret)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/vnd.github+json")
		resp, err := p.httpClient().Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		if resp.StatusCode == http.StatusNotFound {
			// Already revoked / unknown token: the desired end
			// state (token unusable) already holds.
			return nil
		}
		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
			return fmt.Errorf("oauth provider github revoke returned %d", resp.StatusCode)
		}
		return nil
	case "google":
		u := p.RevokeURL
		if u == "" {
			u = "https://oauth2.googleapis.com/revoke"
		}
		form := url.Values{}
		form.Set("token", refreshToken)
		resp, err := p.httpClient().PostForm(u, form)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("oauth provider google revoke returned %d", resp.StatusCode)
		}
		return nil
	case "slack":
		u := p.RevokeURL
		if u == "" {
			u = "https://slack.com/api/auth.revoke"
		}
		form := url.Values{}
		form.Set("token", refreshToken)
		resp, err := p.httpClient().PostForm(u, form)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			return err
		}
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("oauth provider slack revoke returned %d", resp.StatusCode)
		}
		var out struct {
			OK    bool   `json:"ok"`
			Error string `json:"error"`
		}
		if err := json.Unmarshal(body, &out); err != nil {
			return fmt.Errorf("oauth provider slack: invalid revoke response: %w", err)
		}
		if !out.OK {
			return fmt.Errorf("oauth provider slack revoke failed: %s", out.Error)
		}
		return nil
	default:
		return fmt.Errorf("oauth provider %s: revocation not supported", p.ProviderID)
	}
}

// ExchangeCode exchanges an authorization code for a refresh token.
// Returns the refresh token only; the caller must encrypt it into a
// Connection immediately and must never return it to a client/agent.
func (p *Provider) ExchangeCode(code, codeVerifier string) (string, error) {
	if code == "" {
		return "", errors.New("missing authorization code")
	}
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", p.RedirectURL)
	form.Set("client_id", p.ClientID)
	form.Set("client_secret", p.ClientSecret)
	if codeVerifier != "" {
		form.Set("code_verifier", codeVerifier)
	}
	out, err := p.postForm(form)
	if err != nil {
		return "", err
	}
	refresh := strField(out, "refresh_token")
	if refresh == "" {
		return "", fmt.Errorf("oauth provider %s returned no refresh_token (Google only returns one on first consent with access_type=offline; re-authorise with prompt=consent)", p.ProviderID)
	}
	return refresh, nil
}
