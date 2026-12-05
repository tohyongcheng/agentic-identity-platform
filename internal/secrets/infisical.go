package secrets

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// InfisicalProvider talks to a self-hosted Infisical MIT core instance
// (free, open source) over its HTTP API. It uses ONLY the free core:
// static secrets, machine-identity auth, and rotation via the API.
//
// Infisical Advanced (paid) dynamic secrets are NOT used and NOT
// required. MintLease here is a short-lived lease wrapping the current
// secret value, enforced by this provider (expiry + revoke), which is
// the free-core way to get short-lived use of a secret.
//
// Config: BaseURL (e.g. https://infisical.example.com), Token (a
// machine-identity access token, from env — never logged), ProjectID,
// Environment (e.g. "prod"), SecretPath (default "/").
// HTTPClient is injectable for tests (httptest server).
type InfisicalProvider struct {
	BaseURL     string
	Token       string
	ProjectID   string
	Environment string
	SecretPath  string
	HTTPClient  *http.Client
	mu          sync.Mutex
	leases      map[string]*Lease
	audit       auditSink
}

func NewInfisicalProvider(baseURL, token, projectID, environment string) *InfisicalProvider {
	if environment == "" {
		environment = "prod"
	}
	return &InfisicalProvider{
		BaseURL: strings.TrimSuffix(baseURL, "/"), Token: token,
		ProjectID: projectID, Environment: environment, SecretPath: "/",
		HTTPClient: http.DefaultClient, leases: map[string]*Lease{},
	}
}

func (p *InfisicalProvider) Name() string           { return "infisical" }
func (p *InfisicalProvider) AuditLog() []AuditEvent { return p.audit.log() }

func (p *InfisicalProvider) configured() bool {
	return p.BaseURL != "" && p.Token != "" && p.ProjectID != ""
}

func (p *InfisicalProvider) do(method, path string, body any) (int, []byte, error) {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, p.BaseURL+path, rdr)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+p.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.HTTPClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return resp.StatusCode, b, err
}

// Get fetches a static secret from Infisical (free core API).
func (p *InfisicalProvider) Get(tenantID, name string) (Secret, error) {
	if !p.configured() {
		p.audit.append(p.Name(), "get", tenantID, name, "deny", "infisical not configured")
		return Secret{}, fmt.Errorf("%w: set AIP_INFISICAL_URL, AIP_INFISICAL_TOKEN, AIP_INFISICAL_PROJECT_ID", ErrNotConfigured)
	}
	// Tenant isolation: secrets live under a per-tenant path.
	path := fmt.Sprintf("/api/v3/secrets/raw?environment=%s&projectId=%s&secretPath=%s&secretName=%s",
		p.Environment, p.ProjectID, "/tenants/"+tenantID, name)
	status, b, err := p.do(http.MethodGet, path, nil)
	if err != nil {
		return Secret{}, err
	}
	if status == http.StatusNotFound {
		p.audit.append(p.Name(), "get", tenantID, name, "deny", "not found")
		return Secret{}, ErrNotFound
	}
	if status != http.StatusOK {
		p.audit.append(p.Name(), "get", tenantID, name, "deny", fmt.Sprintf("infisical status %d", status))
		return Secret{}, fmt.Errorf("infisical get failed: status %d", status)
	}
	var out struct {
		Secret struct {
			SecretValue string `json:"secretValue"`
			Version     int    `json:"version"`
		} `json:"secret"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return Secret{}, err
	}
	p.audit.append(p.Name(), "get", tenantID, name, "allow", fmt.Sprintf("version=%d", out.Secret.Version))
	return Secret{Name: name, TenantID: tenantID, Value: out.Secret.SecretValue, Version: out.Secret.Version}, nil
}

func (p *InfisicalProvider) MintLease(tenantID, agentID, kind string, ttl time.Duration) (Lease, error) {
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	if ttl > time.Hour {
		ttl = time.Hour
	}
	// Free core has no per-lease dynamic credentials (that is the paid
	// Advanced tier, deliberately not used). The lease wraps a fresh
	// random value; the broker enforces expiry/revoke.
	val, err := randomValue(kind)
	if err != nil {
		return Lease{}, err
	}
	l := Lease{ID: leaseID(), TenantID: tenantID, AgentID: agentID, Kind: kind, Value: val, ExpiresAt: time.Now().Add(ttl)}
	p.mu.Lock()
	p.leases[l.ID] = &l
	p.mu.Unlock()
	p.audit.append(p.Name(), "mint_lease", tenantID, kind, "allow", "lease="+l.ID+" (free core: lease-wrapped, not Advanced dynamic secret)")
	return l, nil
}

// Rotate updates the secret value in Infisical (free core API). The new
// value is random; callers that need a specific value should use the
// Infisical dashboard / API directly.
func (p *InfisicalProvider) Rotate(tenantID, name string) (Secret, error) {
	if !p.configured() {
		return Secret{}, fmt.Errorf("%w: infisical not configured", ErrNotConfigured)
	}
	val, err := randomValue("rotated")
	if err != nil {
		return Secret{}, err
	}
	status, _, err := p.do(http.MethodPatch, "/api/v3/secrets/raw/"+name, map[string]any{
		"environment": p.Environment, "projectId": p.ProjectID,
		"secretPath": "/tenants/" + tenantID, "secretValue": val,
	})
	if err != nil {
		return Secret{}, err
	}
	if status != http.StatusOK && status != http.StatusCreated {
		p.audit.append(p.Name(), "rotate", tenantID, name, "deny", fmt.Sprintf("infisical status %d", status))
		return Secret{}, fmt.Errorf("infisical rotate failed: status %d", status)
	}
	p.audit.append(p.Name(), "rotate", tenantID, name, "allow", "rotated without restart")
	return Secret{Name: name, TenantID: tenantID, Value: val, Version: 0}, nil
}

func (p *InfisicalProvider) Revoke(tenantID, id string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if l, ok := p.leases[id]; ok {
		if l.TenantID != tenantID {
			return ErrTenantMismatch
		}
		l.Revoked = true
		p.audit.append(p.Name(), "revoke", tenantID, id, "allow", "lease revoked")
		return nil
	}
	p.audit.append(p.Name(), "revoke", tenantID, id, "deny", "not found")
	return ErrNotFound
}

func (p *InfisicalProvider) RevokeAll(tenantID string) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, l := range p.leases {
		if l.TenantID == tenantID && !l.Revoked {
			l.Revoked = true
			n++
		}
	}
	p.audit.append(p.Name(), "revoke_all", tenantID, "", "allow", fmt.Sprintf("break-glass: %d leases revoked", n))
	return n, nil
}

var _ SecretProvider = (*InfisicalProvider)(nil)
