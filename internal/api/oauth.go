package api

import (
	"net/http"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/auth"
	"github.com/tohyongcheng/agentic-identity-platform/internal/observability"
	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
)

// OAuthConnect starts the real OAuth 2.0 connect flow for a provider
// (github/google/slack): redirect the logged-in user to the provider
// to authorise, with PKCE S256. The refresh token is obtained in the
// callback and encrypted into a Connection immediately — it is never
// returned to the client or to an agent.
func (s *Server) OAuthConnect(w http.ResponseWriter, r *http.Request) {
	u := s.requireAuth(w, r)
	if u == nil {
		return
	}
	name := r.URL.Query().Get("provider")
	p, ok := s.OAuthProviders[name]
	if !ok {
		writeErr(w, 400, "unknown_provider", "no OAuth provider configured with that name; configure AIP_<NAME>_CLIENT_ID/SECRET (see docs/oauth-providers.md)")
		return
	}
	state := NewID("st")
	verifier := NewID("cv")
	challenge := auth.CodeChallengeS256(verifier)
	http.SetCookie(w, &http.Cookie{Name: "aip_oauth_state", Value: state, Path: "/", HttpOnly: true})
	http.SetCookie(w, &http.Cookie{Name: "aip_oauth_verifier", Value: verifier, Path: "/", HttpOnly: true})
	http.SetCookie(w, &http.Cookie{Name: "aip_oauth_provider", Value: name, Path: "/", HttpOnly: true})
	http.Redirect(w, r, p.AuthURLFor(state, challenge, nil), http.StatusFound)
}

func (s *Server) OAuthCallback(w http.ResponseWriter, r *http.Request) {
	u := s.requireAuth(w, r)
	if u == nil {
		return
	}
	name := r.URL.Query().Get("provider")
	if name == "" {
		if c, err := r.Cookie("aip_oauth_provider"); err == nil {
			name = c.Value
		}
	}
	p, ok := s.OAuthProviders[name]
	if !ok {
		writeErr(w, 400, "unknown_provider", "no OAuth provider configured with that name")
		return
	}
	// Traced: provider name only — the code and refresh token are
	// never recorded in a span, metric or log.
	ctx, span := s.Obs.Start(r.Context(), "api", "oauth.callback",
		observability.ProviderName(name), observability.User(u.ID), observability.Tenant(u.TenantID))
	defer span.End()
	// State check (CSRF): the callback state must match the cookie.
	state := r.URL.Query().Get("state")
	if sc, err := r.Cookie("aip_oauth_state"); err != nil || sc.Value == "" || sc.Value != state {
		writeErr(w, 400, "bad_state", "OAuth state mismatch")
		return
	}
	code := r.URL.Query().Get("code")
	if code == "" {
		writeErr(w, 400, "bad_request", "missing code")
		return
	}
	verifier := ""
	if vc, err := r.Cookie("aip_oauth_verifier"); err == nil {
		verifier = vc.Value
	}
	refresh, err := p.ExchangeCode(code, verifier)
	if err != nil {
		s.Obs.RecordError(ctx, span, "api", "oauth_callback", err)
		s.Obs.RecordOAuthCallback(ctx, name, "error")
		writeErr(w, 502, "oauth_exchange_failed", err.Error())
		return
	}
	// Team-scoped encryption (v0.4e): sealed under the user's team DEK.
	enc, err := s.Vault.EncryptRefreshFor(u.TenantID, u.TeamID, refresh)
	if err != nil {
		writeErr(w, 500, "vault_failed", err.Error())
		return
	}
	// Reuse an existing connection for this provider+user if there
	// is one (re-authorisation rotates the refresh token in place).
	var conn *store.Connection
	for _, c := range s.DB.ListConnections(u.TenantID) {
		if c.UserID == u.ID && c.Provider == name {
			conn = c
			break
		}
	}
	if conn == nil {
		conn = &store.Connection{ID: NewID("con"), TenantID: u.TenantID, UserID: u.ID, Provider: name, CreatedAt: time.Now()}
	}
	conn.EncryptedRefresh = enc
	conn.KeyID = s.Vault.DEKKeyID(u.TenantID, u.TeamID)
	conn.Scopes = p.Scopes
	conn.LastRefreshedAt = time.Now()
	if err := s.DB.PutConnection(conn); err != nil {
		writeErr(w, 500, "store_failed", err.Error())
		return
	}
	s.audit(u, u.TenantID, "connection_create", "allow", "provider="+name+" (oauth connect)")
	s.Obs.RecordOAuthCallback(ctx, name, "allow")
	http.Redirect(w, r, "/ui", http.StatusFound)
}
