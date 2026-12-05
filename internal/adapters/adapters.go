// Package adapters defines the pluggable sandbox runtime contract (spec §9)
// and ships two adapters: local and Northflank egress proxy.
// A provider is added by implementing this interface + a capability profile;
// identity, delegation, policy and audit behaviour do not change.
package adapters

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// CapabilityProfile declares what an adapter can attest / enforce.
// Policy consumes it: weaker attestation or egress = narrower grants.
type CapabilityProfile struct {
	Runtime       string `json:"runtime"`
	Isolation     string `json:"isolation"`
	EgressControl string `json:"egress_control"`
	Attestation   string `json:"attestation"` // strong | weak | none
	Injection     string `json:"injection"`   // placeholder channels supported
	BypassRisk    string `json:"bypass_risk"`
}

// Adapter is the sandbox runtime contract.
type Adapter interface {
	Name() string
	Profile() CapabilityProfile
	Create(sessionID, tenantID, image string) (string, error)
	Destroy(sessionID string) error
	Attest(sessionID string) (string, error)
	InjectPlaceholder(sessionID, name, placeholder string) error
	// RouteEgress returns the egress configuration the session must use
	// (e.g. proxy URL). Empty means "no forced egress — policy must narrow grants".
	RouteEgress(sessionID string) (string, error)
	Observe(sessionID string) ([]string, error)
}

// LocalAdapter is a process-level sandbox stub for development: it creates
// a temp dir per session, writes placeholders to a file there, and wipes
// it on destroy. It is NOT a security boundary — its profile says so,
// and policy must narrow grants for it. Real isolation comes from the
// OS sandbox / microVM adapters in the roadmap.
type LocalAdapter struct{ base string }

func NewLocalAdapter(base string) *LocalAdapter { return &LocalAdapter{base: base} }
func (a *LocalAdapter) Name() string            { return "local" }
func (a *LocalAdapter) Profile() CapabilityProfile {
	return CapabilityProfile{Runtime: "local", Isolation: "process temp-dir (dev only, NOT a security boundary)",
		EgressControl: "none — direct egress possible", Attestation: "none",
		Injection: "placeholder file in session dir", BypassRisk: "high: agent can unset proxy / open direct connections; use only for local development with narrow grants"}
}
func (a *LocalAdapter) dir(sid string) string { return filepath.Join(a.base, sid) }
func (a *LocalAdapter) Create(sessionID, tenantID, image string) (string, error) {
	d := a.dir(sessionID)
	if err := os.MkdirAll(d, 0o755); err != nil {
		return "", err
	}
	return d, os.WriteFile(filepath.Join(d, "session.json"), []byte(fmt.Sprintf(`{"session_id":%q,"tenant_id":%q,"image":%q}`, sessionID, tenantID, image)), 0o600)
}
func (a *LocalAdapter) Destroy(sessionID string) error { return os.RemoveAll(a.dir(sessionID)) }
func (a *LocalAdapter) Attest(sessionID string) (string, error) {
	return "local-dev: no attestation evidence", nil
}
func (a *LocalAdapter) InjectPlaceholder(sessionID, name, placeholder string) error {
	return os.WriteFile(filepath.Join(a.dir(sessionID), name), []byte(placeholder), 0o600)
}
func (a *LocalAdapter) RouteEgress(sessionID string) (string, error) { return "", nil }
func (a *LocalAdapter) Observe(sessionID string) ([]string, error) {
	entries, err := os.ReadDir(a.dir(sessionID))
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out, nil
}

// NorthflankAdapter implements the Northflank BYOC egress pattern from
// spec §4A / §9: the Northflank egress proxy is the RouteEgress
// implementation. It does NOT claim a live Northflank integration:
// without NORTHFLANK_API_URL + NORTHFLANK_EGRESS_PROXY_URL configured,
// Create/RouteEgress return a clear "not configured" error. With them
// configured, RouteEgress returns the proxy URL and Create records the
// session against the configured egress proxy; actual Northflank API
// calls are a documented next step (see docs/adapters/northflank.md).
type NorthflankAdapter struct {
	APIURL         string
	EgressProxyURL string
	APIToken       string // from env only, never logged
}

func NewNorthflankFromEnv() *NorthflankAdapter {
	return &NorthflankAdapter{
		APIURL:         os.Getenv("NORTHFLANK_API_URL"),
		EgressProxyURL: os.Getenv("NORTHFLANK_EGRESS_PROXY_URL"),
		APIToken:       os.Getenv("NORTHFLANK_API_TOKEN"),
	}
}
func (a *NorthflankAdapter) Name() string { return "northflank" }
func (a *NorthflankAdapter) Profile() CapabilityProfile {
	return CapabilityProfile{Runtime: "northflank-byoc", Isolation: "container / sandbox profile in customer cluster",
		EgressControl: "Northflank egress proxy + cluster egress rules", Attestation: "weak (cluster service account; no microVM attestation unless configured)",
		Injection: "placeholder via credential_proxy service (mTLS) or env placeholder", BypassRisk: "must verify proxy cannot be bypassed from the sandbox (direct IP, DNS, IPv6) — record in adapter profile"}
}
func (a *NorthflankAdapter) configured() bool { return a.APIURL != "" && a.EgressProxyURL != "" }
func (a *NorthflankAdapter) Create(sessionID, tenantID, image string) (string, error) {
	if !a.configured() {
		return "", errors.New("northflank adapter not configured: set NORTHFLANK_API_URL and NORTHFLANK_EGRESS_PROXY_URL (see docs/adapters/northflank.md)")
	}
	// v0.1: record the session against the egress proxy. Live Northflank
	// workload creation via its API is a v0.2 item; do not fake it.
	return fmt.Sprintf("northflank://%s/sessions/%s", a.APIURL, sessionID), nil
}
func (a *NorthflankAdapter) Destroy(sessionID string) error {
	if !a.configured() {
		return errors.New("northflank adapter not configured")
	}
	return nil
}
func (a *NorthflankAdapter) Attest(sessionID string) (string, error) {
	if !a.configured() {
		return "", errors.New("northflank adapter not configured")
	}
	return "northflank-byoc: cluster service-account attestation (weak)", nil
}
func (a *NorthflankAdapter) InjectPlaceholder(sessionID, name, placeholder string) error {
	if !a.configured() {
		return errors.New("northflank adapter not configured")
	}
	// Placeholder is delivered via the credential_proxy service, not here.
	return nil
}
func (a *NorthflankAdapter) RouteEgress(sessionID string) (string, error) {
	if !a.configured() {
		return "", errors.New("northflank adapter not configured: set NORTHFLANK_EGRESS_PROXY_URL")
	}
	return a.EgressProxyURL, nil
}
func (a *NorthflankAdapter) Observe(sessionID string) ([]string, error) {
	if !a.configured() {
		return nil, errors.New("northflank adapter not configured")
	}
	return []string{"egress-proxy:" + a.EgressProxyURL}, nil
}

// Registry holds the available adapters.
type Registry struct{ adapters map[string]Adapter }

func NewRegistry(list ...Adapter) *Registry {
	r := &Registry{adapters: map[string]Adapter{}}
	for _, a := range list {
		r.adapters[a.Name()] = a
	}
	return r
}
func (r *Registry) Get(name string) (Adapter, bool) { a, ok := r.adapters[name]; return a, ok }
func (r *Registry) Names() []string {
	var out []string
	for k := range r.adapters {
		out = append(out, k)
	}
	return out
}
func (r *Registry) Profiles() []CapabilityProfile {
	var out []CapabilityProfile
	for _, a := range r.adapters {
		out = append(out, a.Profile())
	}
	return out
}
