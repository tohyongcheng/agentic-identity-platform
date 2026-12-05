package secrets

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// CloudProvider reads cloud secret managers at request time, by the
// broker only, using workload identity — never a stored long-lived
// cloud key.
//
// Supported (all free-as-in-no-extra-licence; cloud API usage itself
// is billed by the cloud at its normal per-call rates, no platform
// licence is needed):
//
//   - aws   — AWS Secrets Manager, via IRSA / EKS Pod Identity.
//     Identity token from AWS_WEB_IDENTITY_TOKEN_FILE.
//   - gcp   — GCP Secret Manager, via Workload Identity Federation.
//     Identity token from the GCE metadata server / GOOGLE_APPLICATION_CREDENTIALS.
//   - azure — Azure Key Vault, via managed identity / Workload Identity.
//     Identity token from the Azure MSI endpoint.
//
// The actual cloud API call is performed by an injected Fetcher, so
// the provider is testable without cloud credentials and without any
// cloud SDK (the platform is stdlib-only). Production fetchers that
// call the real cloud APIs with the workload token are documented in
// docs/secrets.md; until one is wired, the provider returns a clear
// "not configured" error — it never fakes a cloud read.
//
// WorkloadIdentity is the platform-issued token source.
type WorkloadIdentity interface {
	// Token returns a short-lived identity token for this workload.
	Token() (string, error)
	// Name identifies the mechanism, e.g. "irsa", "gce-metadata", "msi".
	Name() string
}

// EnvFileIdentity reads a workload identity token from a file whose
// path is in an env var (e.g. AWS_WEB_IDENTITY_TOKEN_FILE). The file
// is read fresh on every call, so rotated tokens are picked up.
type EnvFileIdentity struct {
	EnvVar string
	Label  string
}

func (e EnvFileIdentity) Name() string { return e.Label }
func (e EnvFileIdentity) Token() (string, error) {
	p := os.Getenv(e.EnvVar)
	if p == "" {
		return "", fmt.Errorf("workload identity env %s not set", e.EnvVar)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return "", err
	}
	t := strings.TrimSpace(string(b))
	if t == "" {
		return "", fmt.Errorf("workload identity token file %s is empty", p)
	}
	return t, nil
}

// MetadataIdentity fetches a token from a metadata endpoint
// (GCE metadata server / Azure MSI). HTTPClient injectable for tests.
type MetadataIdentity struct {
	URL        string
	Label      string
	HTTPClient *http.Client
}

func (m MetadataIdentity) Name() string { return m.Label }
func (m MetadataIdentity) Token() (string, error) {
	c := m.HTTPClient
	if c == nil {
		c = http.DefaultClient
	}
	resp, err := c.Get(m.URL)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("metadata identity: status %d", resp.StatusCode)
	}
	t := strings.TrimSpace(string(b))
	if t == "" {
		return "", fmt.Errorf("metadata identity: empty token")
	}
	return t, nil
}

// Fetcher performs the actual cloud read. It receives the workload
// identity token and the fully-qualified secret name
// ("tenants/<tenant>/<name>") and returns the secret value.
// Production fetchers live in docs/secrets.md as reference code.
type Fetcher func(identityToken, secretName string) (string, error)

type CloudProvider struct {
	Cloud    string // aws | gcp | azure
	Identity WorkloadIdentity
	Fetch    Fetcher
	mu       sync.Mutex
	leases   map[string]*Lease
	audit    auditSink
}

func NewCloudProvider(cloud string, id WorkloadIdentity, fetch Fetcher) *CloudProvider {
	return &CloudProvider{Cloud: cloud, Identity: id, Fetch: fetch, leases: map[string]*Lease{}}
}

func (p *CloudProvider) Name() string           { return "cloud-" + p.Cloud }
func (p *CloudProvider) AuditLog() []AuditEvent { return p.audit.log() }

func (p *CloudProvider) configured() bool { return p.Identity != nil && p.Fetch != nil }

func (p *CloudProvider) Get(tenantID, name string) (Secret, error) {
	if !p.configured() {
		p.audit.append(p.Name(), "get", tenantID, name, "deny", "cloud provider not configured (no workload identity / fetcher)")
		return Secret{}, fmt.Errorf("%w: cloud-%s not configured: workload identity and fetcher required (see docs/secrets.md)", ErrNotConfigured, p.Cloud)
	}
	tok, err := p.Identity.Token()
	if err != nil {
		p.audit.append(p.Name(), "get", tenantID, name, "deny", "workload identity unavailable")
		return Secret{}, fmt.Errorf("workload identity: %w", err)
	}
	// Tenant-scoped secret name: a secret for one tenant can never be
	// addressed as another tenant's secret.
	val, err := p.Fetch(tok, "tenants/"+tenantID+"/"+name)
	if err != nil {
		if err == ErrNotFound {
			p.audit.append(p.Name(), "get", tenantID, name, "deny", "not found")
			return Secret{}, ErrNotFound
		}
		return Secret{}, err
	}
	p.audit.append(p.Name(), "get", tenantID, name, "allow", "read at request time via workload identity")
	return Secret{Name: name, TenantID: tenantID, Value: val, Version: 0}, nil
}

func (p *CloudProvider) MintLease(tenantID, agentID, kind string, ttl time.Duration) (Lease, error) {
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

// Rotate for a cloud secret manager means writing a new version via
// the cloud API; the injected Fetcher is read-only, so rotation is
// performed by the cloud-side rotation / the operator, and this
// method reports that honestly instead of faking a rotation.
func (p *CloudProvider) Rotate(tenantID, name string) (Secret, error) {
	p.audit.append(p.Name(), "rotate", tenantID, name, "deny", "cloud rotation is performed by the cloud rotation service / operator, not by this read-only fetcher")
	return Secret{}, fmt.Errorf("cloud-%s rotate not implemented in the read-only fetcher: use %s automatic rotation or rotate via the cloud console/API", p.Cloud, p.Cloud)
}

func (p *CloudProvider) Revoke(tenantID, id string) error {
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

func (p *CloudProvider) RevokeAll(tenantID string) (int, error) {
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

var _ SecretProvider = (*CloudProvider)(nil)
var _ WorkloadIdentity = EnvFileIdentity{}
var _ WorkloadIdentity = MetadataIdentity{}
