package secrets

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/vault"
)

// LocalVaultProvider is the built-in backend: secrets are envelope-
// encrypted with the platform vault (AES-256-GCM, per-tenant DEK) and
// held in memory. It is always available and needs no external service.
//
// Rotation: a new random value is generated and encrypted under the
// tenant DEK; the version is bumped and the old value is discarded, so
// it stops being returned immediately, without a restart.
// MintLease: a short-lived lease wrapping a fresh random value; the
// value is returned once and the lease is tracked until expiry/revoke.
type LocalVaultProvider struct {
	v       *vault.Vault
	mu      sync.Mutex
	secrets map[string]*storedSecret // tenantID + "\x00" + name
	leases  map[string]*Lease
	audit   auditSink
}

type storedSecret struct {
	tenantID string
	name     string
	cipher   string
	version  int
}

func NewLocalVaultProvider(v *vault.Vault) *LocalVaultProvider {
	return &LocalVaultProvider{
		v:       v,
		secrets: map[string]*storedSecret{},
		leases:  map[string]*Lease{},
	}
}

func (p *LocalVaultProvider) Name() string { return "local" }

func (p *LocalVaultProvider) AuditLog() []AuditEvent { return p.audit.log() }

func key(tenantID, name string) string { return tenantID + "\x00" + name }

// Put stores a secret (used by tests and by initial provisioning; in
// production, secrets arrive via Rotate or via a connected provider).
// It is NOT an agent-facing operation.
func (p *LocalVaultProvider) Put(tenantID, name, plaintext string) error {
	enc, err := p.v.EncryptRefresh(tenantID, plaintext)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	k := key(tenantID, name)
	ver := 1
	if prev, ok := p.secrets[k]; ok {
		ver = prev.version + 1
	}
	p.secrets[k] = &storedSecret{tenantID: tenantID, name: name, cipher: enc, version: ver}
	p.audit.append(p.Name(), "put", tenantID, name, "allow", fmt.Sprintf("version=%d", ver))
	return nil
}

func (p *LocalVaultProvider) Get(tenantID, name string) (Secret, error) {
	p.mu.Lock()
	s, ok := p.secrets[key(tenantID, name)]
	p.mu.Unlock()
	if !ok {
		p.audit.append(p.Name(), "get", tenantID, name, "deny", "not found")
		return Secret{}, ErrNotFound
	}
	if s.tenantID != tenantID {
		p.audit.append(p.Name(), "get", tenantID, name, "deny", "tenant mismatch")
		return Secret{}, ErrTenantMismatch
	}
	plain, err := p.v.DecryptRefresh(tenantID, s.cipher)
	if err != nil {
		p.audit.append(p.Name(), "get", tenantID, name, "deny", "decrypt failed (tampered ciphertext?)")
		return Secret{}, fmt.Errorf("vault decrypt failed: %w", err)
	}
	p.audit.append(p.Name(), "get", tenantID, name, "allow", fmt.Sprintf("version=%d", s.version))
	return Secret{Name: name, TenantID: tenantID, Value: plain, Version: s.version}, nil
}

func (p *LocalVaultProvider) MintLease(tenantID, agentID, kind string, ttl time.Duration) (Lease, error) {
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	if ttl > time.Hour {
		ttl = time.Hour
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

func (p *LocalVaultProvider) Rotate(tenantID, name string) (Secret, error) {
	p.mu.Lock()
	s, ok := p.secrets[key(tenantID, name)]
	p.mu.Unlock()
	if !ok {
		p.audit.append(p.Name(), "rotate", tenantID, name, "deny", "not found")
		return Secret{}, ErrNotFound
	}
	// New value, new ciphertext, version bump — old value is discarded.
	val, err := randomValue("rotated")
	if err != nil {
		return Secret{}, err
	}
	if err := p.Put(tenantID, name, val); err != nil {
		return Secret{}, err
	}
	p.audit.append(p.Name(), "rotate", tenantID, name, "allow", "rotated without restart")
	got, err := p.Get(tenantID, name)
	if err != nil {
		return Secret{}, err
	}
	_ = s
	return got, nil
}

func (p *LocalVaultProvider) Revoke(tenantID, id string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if l, ok := p.leases[id]; ok {
		if l.TenantID != tenantID {
			p.audit.append(p.Name(), "revoke", tenantID, id, "deny", "tenant mismatch")
			return ErrTenantMismatch
		}
		l.Revoked = true
		p.audit.append(p.Name(), "revoke", tenantID, id, "allow", "lease revoked")
		return nil
	}
	// Otherwise treat id as a secret name.
	for k, s := range p.secrets {
		if s.name == id && s.tenantID == tenantID {
			delete(p.secrets, k)
			p.audit.append(p.Name(), "revoke", tenantID, id, "allow", "secret deleted")
			return nil
		}
	}
	p.audit.append(p.Name(), "revoke", tenantID, id, "deny", "not found")
	return ErrNotFound
}

func (p *LocalVaultProvider) RevokeAll(tenantID string) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, l := range p.leases {
		if l.TenantID == tenantID && !l.Revoked {
			l.Revoked = true
			n++
		}
	}
	for k, s := range p.secrets {
		if s.tenantID == tenantID {
			delete(p.secrets, k)
			n++
		}
	}
	p.audit.append(p.Name(), "revoke_all", tenantID, "", "allow", fmt.Sprintf("break-glass: %d items revoked", n))
	return n, nil
}

var _ SecretProvider = (*LocalVaultProvider)(nil)
var _ = errors.New
