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

// --- E2B ---
//
// E2BAdapter implements the E2B Firecracker-microVM pattern (spec §9):
// each sandbox is a microVM; egress is controlled by the sandbox's
// network configuration, not by a proxy URL, so RouteEgress returns
// "" (policy must narrow grants accordingly) and credentials are
// injected at the E2B egress proxy via Secret.fill — which this
// adapter does NOT yet call. Like Northflank, it does NOT claim a
// live integration: without E2B_API_KEY configured, every method
// returns a clear "not configured" error. With it configured,
// Create records the session; live sandbox creation via the E2B API
// is a documented next step (see docs/adapters/e2b-daytona.md).
type E2BAdapter struct {
	APIURL string
	APIKey string // from env only, never logged
}

func NewE2BFromEnv() *E2BAdapter {
	u := os.Getenv("E2B_API_URL")
	if u == "" {
		u = "https://api.e2b.dev"
	}
	return &E2BAdapter{APIURL: u, APIKey: os.Getenv("E2B_API_KEY")}
}

func (a *E2BAdapter) Name() string { return "e2b" }
func (a *E2BAdapter) Profile() CapabilityProfile {
	return CapabilityProfile{Runtime: "e2b-firecracker", Isolation: "Firecracker microVM per sandbox (own guest kernel)",
		EgressControl: "sandbox network allow/deny + egress proxy Secret.fill (not yet called by this adapter)",
		Attestation:   "weak (E2B sandbox metadata; no SVID attestation unless configured)",
		Injection:     "placeholder via E2B egress proxy Secret.fill (planned) — currently placeholder file only in local mode",
		BypassRisk:    "must verify the sandbox cannot reach disallowed hosts directly; E2B egress rules are per-sandbox — record in adapter profile"}
}
func (a *E2BAdapter) configured() bool { return a.APIKey != "" }
func (a *E2BAdapter) Create(sessionID, tenantID, image string) (string, error) {
	if !a.configured() {
		return "", errors.New("e2b adapter not configured: set E2B_API_KEY (see docs/adapters/e2b-daytona.md)")
	}
	return fmt.Sprintf("e2b://%s/sandboxes/%s", a.APIURL, sessionID), nil
}
func (a *E2BAdapter) Destroy(sessionID string) error {
	if !a.configured() {
		return errors.New("e2b adapter not configured")
	}
	return nil
}
func (a *E2BAdapter) Attest(sessionID string) (string, error) {
	if !a.configured() {
		return "", errors.New("e2b adapter not configured")
	}
	return "e2b: Firecracker microVM (attestation via E2B sandbox metadata — verify in production)", nil
}
func (a *E2BAdapter) InjectPlaceholder(sessionID, name, placeholder string) error {
	if !a.configured() {
		return errors.New("e2b adapter not configured")
	}
	return nil
}
func (a *E2BAdapter) RouteEgress(sessionID string) (string, error) {
	if !a.configured() {
		return "", errors.New("e2b adapter not configured")
	}
	// E2B controls egress in the sandbox network config, not via a
	// proxy URL: empty means "no forced proxy — policy must narrow grants".
	return "", nil
}
func (a *E2BAdapter) Observe(sessionID string) ([]string, error) {
	if !a.configured() {
		return nil, errors.New("e2b adapter not configured")
	}
	return []string{"e2b-sandbox:" + sessionID}, nil
}

// --- Daytona ---
//
// DaytonaAdapter implements the Daytona sandbox pattern (spec §9):
// containers (optional Kata/Sysbox) with an outbound proxy URL that
// can be chained for credential injection. Like E2B/Northflank it
// does NOT claim a live integration: without DAYTONA_API_KEY,
// every method returns "not configured". With it configured, Create
// records the session and RouteEgress returns the configured
// outbound proxy URL (DAYTONA_OUTBOUND_PROXY_URL, if set).
type DaytonaAdapter struct {
	APIURL           string
	APIKey           string // from env only, never logged
	OutboundProxyURL string
}

func NewDaytonaFromEnv() *DaytonaAdapter {
	u := os.Getenv("DAYTONA_API_URL")
	if u == "" {
		u = "https://app.daytona.io/api"
	}
	return &DaytonaAdapter{APIURL: u, APIKey: os.Getenv("DAYTONA_API_KEY"), OutboundProxyURL: os.Getenv("DAYTONA_OUTBOUND_PROXY_URL")}
}

func (a *DaytonaAdapter) Name() string { return "daytona" }
func (a *DaytonaAdapter) Profile() CapabilityProfile {
	return CapabilityProfile{Runtime: "daytona", Isolation: "container per sandbox (optional Kata/Sysbox microVM)",
		EgressControl: "outboundProxyUrl chaining (when configured) + Daytona network rules",
		Attestation:   "weak (Daytona sandbox metadata; no SVID attestation unless configured)",
		Injection:     "placeholder via chained outbound proxy (planned) — currently placeholder only",
		BypassRisk:    "must verify the outbound proxy cannot be bypassed from the sandbox (direct IP, DNS, IPv6) — record in adapter profile"}
}
func (a *DaytonaAdapter) configured() bool { return a.APIKey != "" }
func (a *DaytonaAdapter) Create(sessionID, tenantID, image string) (string, error) {
	if !a.configured() {
		return "", errors.New("daytona adapter not configured: set DAYTONA_API_KEY (see docs/adapters/e2b-daytona.md)")
	}
	return fmt.Sprintf("daytona://%s/sandboxes/%s", a.APIURL, sessionID), nil
}
func (a *DaytonaAdapter) Destroy(sessionID string) error {
	if !a.configured() {
		return errors.New("daytona adapter not configured")
	}
	return nil
}
func (a *DaytonaAdapter) Attest(sessionID string) (string, error) {
	if !a.configured() {
		return "", errors.New("daytona adapter not configured")
	}
	return "daytona: container sandbox (attestation via Daytona sandbox metadata — verify in production)", nil
}
func (a *DaytonaAdapter) InjectPlaceholder(sessionID, name, placeholder string) error {
	if !a.configured() {
		return errors.New("daytona adapter not configured")
	}
	return nil
}
func (a *DaytonaAdapter) RouteEgress(sessionID string) (string, error) {
	if !a.configured() {
		return "", errors.New("daytona adapter not configured")
	}
	return a.OutboundProxyURL, nil
}
func (a *DaytonaAdapter) Observe(sessionID string) ([]string, error) {
	if !a.configured() {
		return nil, errors.New("daytona adapter not configured")
	}
	return []string{"daytona-sandbox:" + sessionID}, nil
}
