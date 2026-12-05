// Package attest is the workload-identity attestation layer (v0.2,
// spec §5): SPIFFE IDs and SVIDs, behind an Attestor interface.
//
// Real SPIRE attestation is a gRPC Workload API call to a SPIRE agent
// running on the same node, implemented in spire.go (v0.4d) on the
// free go-spiffe library. SpireAttestor delegates the SVID fetch to
// an injected WorkloadAPI client; with a real SpireWorkloadAPI it
// fetches a genuine X.509 SVID, and with api == nil it returns
// ErrNotImplemented — it never invents an SVID. The LocalAttestor is
// for development only and says so in every attestation it produces.
//
// What IS real here: SPIFFE ID validation (spiffe://trust-domain/path),
// SVID shape/expiry handling, the Attestor interface, and broker
// enforcement — when a Broker has an Attestor, Exchange denies any
// agent whose attestation does not match its registered SPIFFE ID.
package attest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"
)

// ErrNotImplemented is returned by the SPIRE stub when no real
// Workload API client is configured.
var ErrNotImplemented = errors.New("spire workload API client not configured: run a SPIRE agent and configure a gRPC Workload API client (see docs/attestation.md)")

// ValidateSPIFFEID checks id is a well-formed SPIFFE ID:
// spiffe://<trust-domain>/<path> with a non-empty DNS-like trust
// domain and at least one non-empty path segment, no query/fragment.
func ValidateSPIFFEID(id string) error {
	u, err := url.Parse(id)
	if err != nil {
		return fmt.Errorf("invalid spiffe id %q: %w", id, err)
	}
	if u.Scheme != "spiffe" || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("invalid spiffe id %q: must be spiffe://<trust-domain>/<path>", id)
	}
	if !strings.HasPrefix(u.Path, "/") || len(strings.Trim(u.Path, "/")) == 0 {
		return fmt.Errorf("invalid spiffe id %q: path must not be empty", id)
	}
	for _, seg := range strings.Split(u.Path[1:], "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("invalid spiffe id %q: bad path segment %q", id, seg)
		}
	}
	// Trust domain: DNS-like, lower-case, no spaces.
	td := strings.ToLower(u.Host)
	if td != u.Host {
		return fmt.Errorf("invalid spiffe id %q: trust domain must be lower-case", id)
	}
	if strings.ContainsAny(td, " _") {
		return fmt.Errorf("invalid spiffe id %q: trust domain must be a DNS name", id)
	}
	return nil
}

// TrustDomain returns the trust domain of a valid SPIFFE ID.
func TrustDomain(id string) (string, error) {
	if err := ValidateSPIFFEID(id); err != nil {
		return "", err
	}
	u, _ := url.Parse(id)
	return u.Host, nil
}

// SVID is a short-lived workload credential bound to a SPIFFE ID.
type SVID struct {
	SPIFFEID  string    `json:"spiffe_id"`
	Type      string    `json:"type"` // "x509" | "jwt" | "local-dev"
	ExpiresAt time.Time `json:"expires_at"`
	// Raw holds the credential material (PEM / JWT). It is only ever
	// handed to the workload itself, never to another agent.
	Raw []byte `json:"-"`
}

func (s SVID) Expired(now time.Time) bool { return !now.Before(s.ExpiresAt) }

// Attestation is the result of attesting a workload: its identity,
// its SVID, and the evidence the attestor observed.
type Attestation struct {
	SPIFFEID   string            `json:"spiffe_id"`
	SVID       SVID              `json:"svid"`
	Evidence   map[string]string `json:"evidence"`
	AttestedAt time.Time         `json:"attested_at"`
	// Attestor is which attestor produced this (e.g. "local-dev",
	// "spire"). Callers must not trust a "local-dev" attestation
	// as real attestation.
	Attestor string `json:"attestor"`
}

// AttestRequest asks an attestor to attest one workload.
type AttestRequest struct {
	SPIFFEID string
	// Evidence are hints the caller can offer (image, node,
	// namespace, pod name). A real attestor verifies them against
	// the platform; it never trusts them blindly.
	Evidence map[string]string
}

// Attestor attests workloads. Implementations: LocalAttestor (dev),
// SpireAttestor (SPIRE Workload API, stub client — see below).
type Attestor interface {
	Name() string
	Attest(ctx context.Context, req AttestRequest) (*Attestation, error)
}

// LocalAttestor attests anything with a valid SPIFFE ID and labels
// the result local-dev. It is for development and tests only: it
// proves the interface works, not that a workload is what it claims.
type LocalAttestor struct{}

func (LocalAttestor) Name() string { return "local-dev" }

func (LocalAttestor) Attest(_ context.Context, req AttestRequest) (*Attestation, error) {
	if err := ValidateSPIFFEID(req.SPIFFEID); err != nil {
		return nil, err
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	ev := map[string]string{"mode": "local-dev", "warning": "NOT real attestation — development only"}
	for k, v := range req.Evidence {
		ev["hint_"+k] = v
	}
	return &Attestation{
		SPIFFEID: req.SPIFFEID,
		SVID: SVID{SPIFFEID: req.SPIFFEID, Type: "local-dev",
			ExpiresAt: time.Now().Add(time.Hour), Raw: []byte("local-dev-svid-" + hex.EncodeToString(raw))},
		Evidence:   ev,
		AttestedAt: time.Now(),
		Attestor:   "local-dev",
	}, nil
}

// WorkloadAPI is the SPIRE Workload API surface this package needs:
// fetch the SVID for one SPIFFE ID. A production implementation is a
// gRPC client for the SPIRE agent socket (spiffe-workload-api). The
// stub below has no such client; inject a fake in tests.
type WorkloadAPI interface {
	FetchSVID(ctx context.Context, spiffeID string) (SVID, map[string]string, error)
}

// SpireAttestor attests via a SPIRE agent. It validates the SPIFFE
// ID, checks the agent socket exists (if a socket path is set), and
// delegates the SVID fetch to api. With api == nil it returns
// ErrNotImplemented — it never invents an SVID. With a real
// SpireWorkloadAPI (v0.4d, see spire.go) it performs a real gRPC
// Workload API call to the agent.
type SpireAttestor struct {
	SocketPath string
	API        WorkloadAPI // nil => not implemented (honest stub)
}

// NewSpireAttestor returns an attestor backed by api.
func NewSpireAttestor(api WorkloadAPI, socketPath string) *SpireAttestor {
	return &SpireAttestor{SocketPath: socketPath, API: api}
}

func NewSpireAttestorFromEnv() *SpireAttestor {
	socket := os.Getenv("SPIRE_AGENT_SOCKET")
	if socket == "" {
		socket = DefaultSpireSocket
	}
	api := NewSpireWorkloadAPI(socket)
	return &SpireAttestor{SocketPath: socket, API: api}
}

func (a *SpireAttestor) Name() string { return "spire" }

func (a *SpireAttestor) Attest(ctx context.Context, req AttestRequest) (*Attestation, error) {
	if err := ValidateSPIFFEID(req.SPIFFEID); err != nil {
		return nil, err
	}
	if a.SocketPath != "" {
		if _, err := os.Stat(a.SocketPath); err != nil {
			return nil, fmt.Errorf("spire agent socket %q not reachable: %w (is the SPIRE agent running on this node?)", a.SocketPath, err)
		}
		// Best-effort dial check: the socket must accept connections.
		d := net.Dialer{Timeout: 2 * time.Second}
		conn, err := d.DialContext(ctx, "unix", a.SocketPath)
		if err != nil {
			return nil, fmt.Errorf("spire agent socket %q dial failed: %w", a.SocketPath, err)
		}
		_ = conn.Close()
	}
	if a.API == nil {
		return nil, ErrNotImplemented
	}
	svid, evidence, err := a.API.FetchSVID(ctx, req.SPIFFEID)
	if err != nil {
		return nil, err
	}
	if svid.SPIFFEID != req.SPIFFEID {
		return nil, fmt.Errorf("spire returned SVID for %q, requested %q", svid.SPIFFEID, req.SPIFFEID)
	}
	if svid.Expired(time.Now()) {
		return nil, fmt.Errorf("spire returned an expired SVID for %q", req.SPIFFEID)
	}
	return &Attestation{SPIFFEID: req.SPIFFEID, SVID: svid, Evidence: evidence,
		AttestedAt: time.Now(), Attestor: "spire"}, nil
}
