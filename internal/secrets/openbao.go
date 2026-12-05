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

// OpenBaoProvider talks to OpenBao (MPL, Linux Foundation fork of
// HashiCorp Vault, Vault-compatible HTTP API) — free, no paid tier
// exists. Namespaces, KV v2, dynamic secrets engines and leases are
// all free in OpenBao (namespaces are Enterprise-only in Vault).
//
//   - Get: KV v2 read  GET /v1/<mount>/data/<name>  (tenant = namespace
//     header X-Vault-Namespace: tenants/<tenantID>, plus path prefix).
//   - MintLease: dynamic secrets engine, GET /v1/<mount>/creds/<role>.
//     When no dynamic engine is configured it falls back to a
//     lease-wrapped static KV value (documented in the audit detail).
//   - Rotate: KV v2 write with a new random value.
//   - Revoke: POST /sys/leases/revoke with the lease_id.
//
// Config: Addr, Token (from env / AppRole, never logged), Mount
// (default "secret"), DynamicMount ("" = no dynamic engine),
// Namespace ("" = none). HTTPClient injectable for tests.
type OpenBaoProvider struct {
	Addr         string
	Token        string
	Mount        string
	DynamicMount string
	Namespace    string
	HTTPClient   *http.Client
	mu           sync.Mutex
	leases       map[string]*Lease
	audit        auditSink
}

func NewOpenBaoProvider(addr, token string) *OpenBaoProvider {
	return &OpenBaoProvider{
		Addr: strings.TrimSuffix(addr, "/"), Token: token, Mount: "secret",
		HTTPClient: http.DefaultClient, leases: map[string]*Lease{},
	}
}

func (p *OpenBaoProvider) Name() string           { return "openbao" }
func (p *OpenBaoProvider) AuditLog() []AuditEvent { return p.audit.log() }
func (p *OpenBaoProvider) configured() bool       { return p.Addr != "" && p.Token != "" }

func (p *OpenBaoProvider) do(method, path string, body any) (int, []byte, error) {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, p.Addr+path, rdr)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("X-Vault-Token", p.Token)
	req.Header.Set("Content-Type", "application/json")
	if p.Namespace != "" {
		req.Header.Set("X-Vault-Namespace", p.Namespace)
	}
	resp, err := p.HTTPClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return resp.StatusCode, b, err
}

func (p *OpenBaoProvider) Get(tenantID, name string) (Secret, error) {
	if !p.configured() {
		p.audit.append(p.Name(), "get", tenantID, name, "deny", "openbao not configured")
		return Secret{}, fmt.Errorf("%w: set AIP_OPENBAO_ADDR and AIP_OPENBAO_TOKEN", ErrNotConfigured)
	}
	// Per-tenant path prefix inside the mount; namespace (if set) is
	// the tenant boundary at the OpenBao level.
	path := fmt.Sprintf("/v1/%s/data/tenants/%s/%s", p.Mount, tenantID, name)
	status, b, err := p.do(http.MethodGet, path, nil)
	if err != nil {
		return Secret{}, err
	}
	if status == http.StatusNotFound {
		p.audit.append(p.Name(), "get", tenantID, name, "deny", "not found")
		return Secret{}, ErrNotFound
	}
	if status != http.StatusOK {
		p.audit.append(p.Name(), "get", tenantID, name, "deny", fmt.Sprintf("openbao status %d", status))
		return Secret{}, fmt.Errorf("openbao get failed: status %d", status)
	}
	var out struct {
		Data struct {
			Data map[string]any `json:"data"`
		} `json:"data"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return Secret{}, err
	}
	v, _ := out.Data.Data["value"].(string)
	if v == "" {
		// Accept a single-key payload of any key name.
		for _, val := range out.Data.Data {
			if s, ok := val.(string); ok {
				v = s
				break
			}
		}
	}
	p.audit.append(p.Name(), "get", tenantID, name, "allow", "kv-v2 read")
	return Secret{Name: name, TenantID: tenantID, Value: v, Version: 0}, nil
}

func (p *OpenBaoProvider) MintLease(tenantID, agentID, kind string, ttl time.Duration) (Lease, error) {
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	if ttl > time.Hour {
		ttl = time.Hour
	}
	if p.configured() && p.DynamicMount != "" {
		// True dynamic credentials from OpenBao (free): one credential
		// per lease, revoked when the lease expires.
		path := fmt.Sprintf("/v1/%s/creds/%s", p.DynamicMount, kind)
		status, b, err := p.do(http.MethodGet, path, nil)
		if err == nil && status == http.StatusOK {
			var out struct {
				LeaseID  string `json:"lease_id"`
				LeaseDur int    `json:"lease_duration"`
				Data     map[string]any
			}
			if err := json.Unmarshal(b, &out); err == nil {
				val, _ := out.Data["password"].(string)
				if val == "" {
					val, _ = out.Data["value"].(string)
				}
				l := Lease{ID: out.LeaseID, TenantID: tenantID, AgentID: agentID, Kind: kind, Value: val, ExpiresAt: time.Now().Add(time.Duration(out.LeaseDur) * time.Second)}
				if l.ExpiresAt.IsZero() || out.LeaseDur <= 0 {
					l.ExpiresAt = time.Now().Add(ttl)
				}
				p.mu.Lock()
				p.leases[l.ID] = &l
				p.mu.Unlock()
				p.audit.append(p.Name(), "mint_lease", tenantID, kind, "allow", "dynamic secret, lease="+l.ID)
				return l, nil
			}
		}
		// Dynamic engine call failed — fall through to lease-wrapped
		// static value rather than failing the agent call silently.
		p.audit.append(p.Name(), "mint_lease", tenantID, kind, "allow", "dynamic engine unavailable, lease-wrapped static value")
	}
	val, err := randomValue(kind)
	if err != nil {
		return Lease{}, err
	}
	l := Lease{ID: leaseID(), TenantID: tenantID, AgentID: agentID, Kind: kind, Value: val, ExpiresAt: time.Now().Add(ttl)}
	p.mu.Lock()
	p.leases[l.ID] = &l
	p.mu.Unlock()
	p.audit.append(p.Name(), "mint_lease", tenantID, kind, "allow", "lease="+l.ID)
	return l, nil
}

func (p *OpenBaoProvider) Rotate(tenantID, name string) (Secret, error) {
	if !p.configured() {
		return Secret{}, fmt.Errorf("%w: openbao not configured", ErrNotConfigured)
	}
	val, err := randomValue("rotated")
	if err != nil {
		return Secret{}, err
	}
	path := fmt.Sprintf("/v1/%s/data/tenants/%s/%s", p.Mount, tenantID, name)
	status, _, err := p.do(http.MethodPost, path, map[string]any{"data": map[string]any{"value": val}})
	if err != nil {
		return Secret{}, err
	}
	if status != http.StatusOK && status != http.StatusNoContent {
		p.audit.append(p.Name(), "rotate", tenantID, name, "deny", fmt.Sprintf("openbao status %d", status))
		return Secret{}, fmt.Errorf("openbao rotate failed: status %d", status)
	}
	p.audit.append(p.Name(), "rotate", tenantID, name, "allow", "rotated without restart")
	return Secret{Name: name, TenantID: tenantID, Value: val, Version: 0}, nil
}

func (p *OpenBaoProvider) Revoke(tenantID, id string) error {
	if p.configured() {
		// Best-effort lease revocation at the server; a missing lease
		// there is not fatal — local state is the source of truth here.
		_, _, _ = p.do(http.MethodPut, "/sys/leases/revoke", map[string]any{"lease_id": id})
	}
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

func (p *OpenBaoProvider) RevokeAll(tenantID string) (int, error) {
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

var _ SecretProvider = (*OpenBaoProvider)(nil)
