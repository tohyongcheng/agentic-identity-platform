// Package secrets implements the ideal secrets integration for the
// Agentic Identity Platform, using ONLY free / open-source technologies.
// No paid / enterprise tier is required to run any of it.
//
// Design (spec §6, §8; docs/secrets.md):
//
//   - SecretProvider is the single interface every backend implements:
//     Get / MintLease / Rotate / Revoke (+ RevokeAll for break-glass).
//   - The broker is the ONLY reader of a provider. Agents never read
//     secrets directly, never receive refresh tokens, and only ever see
//     a placeholder; the gateway injects the real value at egress.
//   - Backends:
//     local      — the built-in vault (AES-256-GCM envelope encryption,
//     per-tenant DEK). Always available, no external service.
//     infisical  — Infisical MIT core, self-hosted, free. Static
//     secrets + rotation via its open API. Infisical
//     Advanced (paid) dynamic secrets are NOT used and
//     NOT required; MintLease here is a short-lived lease
//     wrapping the current secret value.
//     openbao    — OpenBao (MPL, Linux Foundation, Vault-compatible),
//     free. KV v2 + dynamic secrets engines + leases +
//     namespaces (namespaces are free in OpenBao, unlike
//     Vault Enterprise). No paid tier exists.
//     cloud      — AWS Secrets Manager / GCP Secret Manager / Azure Key
//     Vault, read at request time by the broker only, via
//     workload identity (IRSA / Workload Identity
//     Federation / managed identity). No long-lived cloud
//     keys are stored; the platform token is obtained
//     from the platform (token file / metadata endpoint).
//   - Every Get / MintLease / Rotate / Revoke is audited, with tenant,
//     actor (broker), secret name, and allow/deny. Audit events never
//     contain a secret value.
//   - Rotation works without a restart: Rotate issues a new version and
//     the old value stops being returned immediately.
package secrets

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Secret is a named secret value as returned to the broker ONLY.
// It must never be serialised to an agent-facing API response.
type Secret struct {
	Name      string    `json:"-"`
	TenantID  string    `json:"-"`
	Value     string    `json:"-"`
	Version   int       `json:"version"`
	ExpiresAt time.Time `json:"expires_at,omitempty"`
}

// Lease is a short-lived dynamic secret, returned once at mint time.
type Lease struct {
	ID        string    `json:"id"`
	TenantID  string    `json:"tenant_id"`
	AgentID   string    `json:"agent_id"`
	Kind      string    `json:"kind"`
	Value     string    `json:"-"` // shown once, never persisted
	ExpiresAt time.Time `json:"expires_at"`
	Revoked   bool      `json:"revoked"`
}

func (l *Lease) Live(now time.Time) bool { return !l.Revoked && now.Before(l.ExpiresAt) }

// AuditEvent records one provider operation. Values are never recorded.
type AuditEvent struct {
	Timestamp time.Time `json:"timestamp"`
	TenantID  string    `json:"tenant_id"`
	Provider  string    `json:"provider"`
	Action    string    `json:"action"` // get | mint_lease | rotate | revoke | revoke_all
	Name      string    `json:"name,omitempty"`
	Decision  string    `json:"decision"` // allow | deny
	Detail    string    `json:"detail,omitempty"`
}

var (
	ErrNotFound       = errors.New("secret not found")
	ErrTenantMismatch = errors.New("secret belongs to another tenant")
	ErrNotConfigured  = errors.New("secret provider not configured")
	ErrRevoked        = errors.New("secret or lease revoked")
	ErrExpired        = errors.New("secret or lease expired")
)

// SecretProvider is the pluggable backend contract. All methods are
// broker-only; no agent-facing code may hold a SecretProvider.
type SecretProvider interface {
	Name() string
	// Get returns the current value of a named secret for a tenant.
	Get(tenantID, name string) (Secret, error)
	// MintLease mints a short-lived dynamic secret for an agent.
	MintLease(tenantID, agentID, kind string, ttl time.Duration) (Lease, error)
	// Rotate issues a new version of a named secret without a restart.
	// The old value stops being returned immediately.
	Rotate(tenantID, name string) (Secret, error)
	// Revoke revokes a lease (by lease ID) or a named secret.
	Revoke(tenantID, id string) error
	// RevokeAll is break-glass: revoke every lease and rotate every
	// secret for a tenant. Returns the number of items affected.
	RevokeAll(tenantID string) (int, error)
	// AuditLog returns the provider's audit events, newest last.
	AuditLog() []AuditEvent
}

// auditSink collects audit events for a provider.
type auditSink struct {
	mu     sync.Mutex
	events []AuditEvent
}

func (a *auditSink) append(provider, action, tenantID, name, decision, detail string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, AuditEvent{
		Timestamp: time.Now(), Provider: provider, Action: action,
		TenantID: tenantID, Name: name, Decision: decision, Detail: detail,
	})
}

func (a *auditSink) log() []AuditEvent {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]AuditEvent, len(a.events))
	copy(out, a.events)
	return out
}

func randomValue(prefix string) (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return prefix + "_" + hex.EncodeToString(b), nil
}

func leaseID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "slease_" + hex.EncodeToString(b)
}

// Registry holds the configured providers. The broker asks the registry
// for the default provider; operators may also address one by name.
type Registry struct {
	mu      sync.RWMutex
	byName  map[string]SecretProvider
	defName string
}

func NewRegistry(defName string, providers ...SecretProvider) *Registry {
	r := &Registry{byName: map[string]SecretProvider{}, defName: defName}
	for _, p := range providers {
		r.byName[p.Name()] = p
	}
	return r
}

func (r *Registry) Get(name string) (SecretProvider, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.byName[name]
	return p, ok
}

func (r *Registry) Default() (SecretProvider, error) {
	p, ok := r.Get(r.defName)
	if !ok {
		return nil, fmt.Errorf("%w: no provider named %q", ErrNotConfigured, r.defName)
	}
	return p, nil
}

func (r *Registry) Names() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []string
	for k := range r.byName {
		out = append(out, k)
	}
	return out
}

// NamesAreFreeAndOpenSource is a compile-time-adjacent assertion used by
// tests: every provider the platform ships must be free / open source.
// Paid-only backends must never be added to this list.
func FreeOpenSourceProviderNames() []string {
	return []string{"local", "infisical", "openbao", "cloud-aws", "cloud-gcp", "cloud-azure"}
}
