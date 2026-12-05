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
	if _, err := os.Stat(a.dir(sessionID)); err != nil {
		return "", fmt.Errorf("local attest %s: %w", sessionID, err)
	}
	return "local-dev: no attestation evidence", nil
}
func (a *LocalAdapter) InjectPlaceholder(sessionID, name, placeholder string) error {
	return os.WriteFile(filepath.Join(a.dir(sessionID), name), []byte(placeholder), 0o600)
}

// ReadFile returns the content of a placeholder file in the session
// dir. It is used by the conformance suite (internal/conformance) to
// prove the placeholder — and never the real secret — is what the
// sandbox holds. It is not part of the Adapter interface.
func (a *LocalAdapter) ReadFile(sessionID, name string) (string, error) {
	b, err := os.ReadFile(filepath.Join(a.dir(sessionID), name))
	if err != nil {
		return "", err
	}
	return string(b), nil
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

// --- Modal ---
//
// ModalAdapter implements the Modal sandbox pattern (spec §9, v0.3):
// gVisor-isolated sandboxes. Egress is controlled by the sandbox's
// network configuration, not a proxy URL, so RouteEgress returns "".
// Like the other adapters it does NOT claim a live integration:
// without MODAL_API_KEY configured, every method returns a clear
// "not configured" error. With it configured, Create records the
// session; live sandbox creation via the Modal API is a documented
// next step (see docs/adapters/modal-vercel-cloudflare-microsandbox.md).
type ModalAdapter struct {
	APIURL string
	APIKey string // from env only, never logged
}

func NewModalFromEnv() *ModalAdapter {
	u := os.Getenv("MODAL_API_URL")
	if u == "" {
		u = "https://api.modal.com"
	}
	return &ModalAdapter{APIURL: u, APIKey: os.Getenv("MODAL_API_KEY")}
}

func (a *ModalAdapter) Name() string { return "modal" }
func (a *ModalAdapter) Profile() CapabilityProfile {
	return CapabilityProfile{Runtime: "modal", Isolation: "gVisor-isolated sandbox per session",
		EgressControl: "sandbox network configuration (no forced proxy)", Attestation: "weak (Modal sandbox metadata)",
		Injection:  "placeholder via gateway (planned) — currently placeholder only",
		BypassRisk: "must verify the sandbox cannot reach disallowed hosts directly — record in adapter profile"}
}
func (a *ModalAdapter) configured() bool { return a.APIKey != "" }
func (a *ModalAdapter) Create(sessionID, tenantID, image string) (string, error) {
	if !a.configured() {
		return "", errors.New("modal adapter not configured: set MODAL_API_KEY (see docs/adapters/modal-vercel-cloudflare-microsandbox.md)")
	}
	return fmt.Sprintf("modal://%s/sandboxes/%s", a.APIURL, sessionID), nil
}
func (a *ModalAdapter) Destroy(sessionID string) error {
	if !a.configured() {
		return errors.New("modal adapter not configured")
	}
	return nil
}
func (a *ModalAdapter) Attest(sessionID string) (string, error) {
	if !a.configured() {
		return "", errors.New("modal adapter not configured")
	}
	return "modal: gVisor sandbox (attestation via Modal sandbox metadata — verify in production)", nil
}
func (a *ModalAdapter) InjectPlaceholder(sessionID, name, placeholder string) error {
	if !a.configured() {
		return errors.New("modal adapter not configured")
	}
	return nil
}
func (a *ModalAdapter) RouteEgress(sessionID string) (string, error) {
	if !a.configured() {
		return "", errors.New("modal adapter not configured")
	}
	return "", nil
}
func (a *ModalAdapter) Observe(sessionID string) ([]string, error) {
	if !a.configured() {
		return nil, errors.New("modal adapter not configured")
	}
	return []string{"modal-sandbox:" + sessionID}, nil
}

// --- Vercel Sandbox ---
//
// VercelAdapter implements the Vercel Sandbox pattern (spec §9, v0.3):
// Firecracker microVMs with a host-level firewall and credential
// brokering via transform rules. RouteEgress returns "" — egress is
// controlled by the Vercel firewall, not a proxy URL — and credential
// injection via transform rules is planned, not yet called. Without
// VERCEL_API_TOKEN, every method returns "not configured".
type VercelAdapter struct {
	APIURL string
	APIKey string // from env only, never logged
}

func NewVercelFromEnv() *VercelAdapter {
	u := os.Getenv("VERCEL_API_URL")
	if u == "" {
		u = "https://api.vercel.com"
	}
	return &VercelAdapter{APIURL: u, APIKey: os.Getenv("VERCEL_API_TOKEN")}
}

func (a *VercelAdapter) Name() string { return "vercel" }
func (a *VercelAdapter) Profile() CapabilityProfile {
	return CapabilityProfile{Runtime: "vercel-sandbox", Isolation: "Firecracker microVM per sandbox",
		EgressControl: "host-level firewall (allow-all / deny-all / custom, runtime-updatable)", Attestation: "weak (Vercel sandbox metadata)",
		Injection:  "placeholder via Vercel transform rules (planned) — currently placeholder only",
		BypassRisk: "must verify the firewall cannot be bypassed from the sandbox — record in adapter profile"}
}
func (a *VercelAdapter) configured() bool { return a.APIKey != "" }
func (a *VercelAdapter) Create(sessionID, tenantID, image string) (string, error) {
	if !a.configured() {
		return "", errors.New("vercel adapter not configured: set VERCEL_API_TOKEN (see docs/adapters/modal-vercel-cloudflare-microsandbox.md)")
	}
	return fmt.Sprintf("vercel://%s/sandboxes/%s", a.APIURL, sessionID), nil
}
func (a *VercelAdapter) Destroy(sessionID string) error {
	if !a.configured() {
		return errors.New("vercel adapter not configured")
	}
	return nil
}
func (a *VercelAdapter) Attest(sessionID string) (string, error) {
	if !a.configured() {
		return "", errors.New("vercel adapter not configured")
	}
	return "vercel: Firecracker microVM (attestation via Vercel sandbox metadata — verify in production)", nil
}
func (a *VercelAdapter) InjectPlaceholder(sessionID, name, placeholder string) error {
	if !a.configured() {
		return errors.New("vercel adapter not configured")
	}
	return nil
}
func (a *VercelAdapter) RouteEgress(sessionID string) (string, error) {
	if !a.configured() {
		return "", errors.New("vercel adapter not configured")
	}
	return "", nil
}
func (a *VercelAdapter) Observe(sessionID string) ([]string, error) {
	if !a.configured() {
		return nil, errors.New("vercel adapter not configured")
	}
	return []string{"vercel-sandbox:" + sessionID}, nil
}

// --- Cloudflare Sandbox ---
//
// CloudflareAdapter implements the Cloudflare Sandbox pattern
// (spec §9, v0.3): sandboxes whose outbound traffic passes through
// Cloudflare Workers, where outbound handlers add credentials — the
// sandbox never sees the token. RouteEgress returns "" (no proxy
// URL; the Worker is the egress control). Without
// CLOUDFLARE_API_TOKEN + CLOUDFLARE_ACCOUNT_ID, every method
// returns "not configured".
type CloudflareAdapter struct {
	APIURL    string
	APIKey    string // from env only, never logged
	AccountID string
}

func NewCloudflareFromEnv() *CloudflareAdapter {
	u := os.Getenv("CLOUDFLARE_API_URL")
	if u == "" {
		u = "https://api.cloudflare.com/client/v4"
	}
	return &CloudflareAdapter{APIURL: u, APIKey: os.Getenv("CLOUDFLARE_API_TOKEN"), AccountID: os.Getenv("CLOUDFLARE_ACCOUNT_ID")}
}

func (a *CloudflareAdapter) Name() string { return "cloudflare" }
func (a *CloudflareAdapter) Profile() CapabilityProfile {
	return CapabilityProfile{Runtime: "cloudflare-sandbox", Isolation: "isolated sandbox per session (Workers runtime)",
		EgressControl: "Workers outbound handlers add credentials; allowedHosts list", Attestation: "weak (Cloudflare sandbox metadata)",
		Injection:  "placeholder via Workers outbound handler (planned) — currently placeholder only",
		BypassRisk: "must verify allowedHosts cannot be bypassed from the sandbox — record in adapter profile"}
}
func (a *CloudflareAdapter) configured() bool { return a.APIKey != "" && a.AccountID != "" }
func (a *CloudflareAdapter) Create(sessionID, tenantID, image string) (string, error) {
	if !a.configured() {
		return "", errors.New("cloudflare adapter not configured: set CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID (see docs/adapters/modal-vercel-cloudflare-microsandbox.md)")
	}
	return fmt.Sprintf("cloudflare://%s/accounts/%s/sandboxes/%s", a.APIURL, a.AccountID, sessionID), nil
}
func (a *CloudflareAdapter) Destroy(sessionID string) error {
	if !a.configured() {
		return errors.New("cloudflare adapter not configured")
	}
	return nil
}
func (a *CloudflareAdapter) Attest(sessionID string) (string, error) {
	if !a.configured() {
		return "", errors.New("cloudflare adapter not configured")
	}
	return "cloudflare: sandbox (attestation via Cloudflare sandbox metadata — verify in production)", nil
}
func (a *CloudflareAdapter) InjectPlaceholder(sessionID, name, placeholder string) error {
	if !a.configured() {
		return errors.New("cloudflare adapter not configured")
	}
	return nil
}
func (a *CloudflareAdapter) RouteEgress(sessionID string) (string, error) {
	if !a.configured() {
		return "", errors.New("cloudflare adapter not configured")
	}
	return "", nil
}
func (a *CloudflareAdapter) Observe(sessionID string) ([]string, error) {
	if !a.configured() {
		return nil, errors.New("cloudflare adapter not configured")
	}
	return []string{"cloudflare-sandbox:" + sessionID}, nil
}

// --- Microsandbox ---
//
// MicrosandboxAdapter implements the Microsandbox pattern (spec §9,
// v0.3): an open-source, self-hostable sandbox (E2B-compatible API)
// with local port forwarding. It is the only adapter in this file
// that can run entirely on the operator's own infrastructure.
// Without MICROSANDBOX_API_URL configured, every method returns
// "not configured". RouteEgress returns
// MICROSANDBOX_EGRESS_PROXY_URL when set, otherwise "".
type MicrosandboxAdapter struct {
	APIURL           string
	APIKey           string // optional for self-hosted; from env only, never logged
	OutboundProxyURL string
}

func NewMicrosandboxFromEnv() *MicrosandboxAdapter {
	u := os.Getenv("MICROSANDBOX_API_URL")
	if u == "" {
		u = "http://localhost:5555"
	}
	return &MicrosandboxAdapter{APIURL: u, APIKey: os.Getenv("MICROSANDBOX_API_KEY"), OutboundProxyURL: os.Getenv("MICROSANDBOX_EGRESS_PROXY_URL")}
}

func (a *MicrosandboxAdapter) Name() string { return "microsandbox" }
func (a *MicrosandboxAdapter) Profile() CapabilityProfile {
	return CapabilityProfile{Runtime: "microsandbox", Isolation: "sandbox per session (self-hostable, E2B-compatible API)",
		EgressControl: "egress proxy when configured + sandbox network rules", Attestation: "weak (Microsandbox sandbox metadata)",
		Injection:  "placeholder via egress proxy (planned) — currently placeholder only",
		BypassRisk: "must verify the egress proxy cannot be bypassed from the sandbox — record in adapter profile"}
}
func (a *MicrosandboxAdapter) configured() bool {
	return os.Getenv("MICROSANDBOX_API_URL") != "" || a.APIKey != ""
}
func (a *MicrosandboxAdapter) Create(sessionID, tenantID, image string) (string, error) {
	if !a.configured() {
		return "", errors.New("microsandbox adapter not configured: set MICROSANDBOX_API_URL (see docs/adapters/modal-vercel-cloudflare-microsandbox.md)")
	}
	return fmt.Sprintf("microsandbox://%s/sandboxes/%s", a.APIURL, sessionID), nil
}
func (a *MicrosandboxAdapter) Destroy(sessionID string) error {
	if !a.configured() {
		return errors.New("microsandbox adapter not configured")
	}
	return nil
}
func (a *MicrosandboxAdapter) Attest(sessionID string) (string, error) {
	if !a.configured() {
		return "", errors.New("microsandbox adapter not configured")
	}
	return "microsandbox: sandbox (attestation via Microsandbox sandbox metadata — verify in production)", nil
}
func (a *MicrosandboxAdapter) InjectPlaceholder(sessionID, name, placeholder string) error {
	if !a.configured() {
		return errors.New("microsandbox adapter not configured")
	}
	return nil
}
func (a *MicrosandboxAdapter) RouteEgress(sessionID string) (string, error) {
	if !a.configured() {
		return "", errors.New("microsandbox adapter not configured")
	}
	return a.OutboundProxyURL, nil
}
func (a *MicrosandboxAdapter) Observe(sessionID string) ([]string, error) {
	if !a.configured() {
		return nil, errors.New("microsandbox adapter not configured")
	}
	return []string{"microsandbox:" + sessionID}, nil
}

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
