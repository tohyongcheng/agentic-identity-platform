// Cross-host attestation (v1.3, spec §5).
//
// The SPIRE Workload API can only fetch SVIDs for workloads on the
// same host as the agent: a hop on another host cannot be attested
// that way, and v1.1's per-hop attestation refused such hops. This
// file adds the server-side query that closes the gap:
//
//   - SpireServerAttestor asks the SPIRE server (the one source of
//     truth for the whole trust domain) whether the hop's SPIFFE ID
//     has a live, attested agent: an entry exists for it, the agent
//     is not banned, and its X.509 SVID has not expired. That proves
//     registration + live agent attestation on any host. It does NOT
//     prove a fresh SVID — the server does not hold SVIDs, only
//     their serials and expiries; the fresh-SVID check still
//     happens on the workload's own host via the Workload API.
//   - HTTPPeerAttestor asks a peer AIP server's
//     POST /v1/attest/remote endpoint, which attests through its
//     local attestor and returns the attestation — without SVID
//     bytes, which never leave the host that owns them. This is the
//     path that works without a SPIRE server, and the one the
//     multi-replica tests exercise.
//
// Both are behind the RemoteAttestor interface; the chain verifier
// routes each hop to the local attestor or the remote one based on
// the agent's AttestEndpoint (empty = this host).
package attest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	agentv1 "github.com/spiffe/spire-api-sdk/proto/spire/api/server/agent/v1"
	entryv1 "github.com/spiffe/spire-api-sdk/proto/spire/api/server/entry/v1"
	"github.com/spiffe/spire-api-sdk/proto/spire/api/types"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// RemoteAttestor attests a workload that runs on another host.
// endpoint is the peer to ask (a base URL for the HTTP peer
// attestor; ignored by the SPIRE-server attestor, whose server is
// configured once).
type RemoteAttestor interface {
	Name() string
	AttestRemote(ctx context.Context, endpoint string, req AttestRequest) (*Attestation, error)
}

// ErrRemoteAttestationFailed is returned when a remote attestor
// cannot prove the workload.
var ErrRemoteAttestationFailed = errors.New("remote attestation failed")

// splitSPIFFEID parses "spiffe://trust-domain/path" into its parts.
func splitSPIFFEID(id string) (trustDomain, path string, err error) {
	if err := ValidateSPIFFEID(id); err != nil {
		return "", "", err
	}
	u, _ := url.Parse(id)
	return u.Host, u.Path, nil
}

// --- SPIRE server attestor ---

// serverEntryClient is the narrow slice of the SPIRE server Entry
// API this attestor needs (ListEntries by SPIFFE ID). The real
// client is entryv1.EntryClient; tests substitute a stub.
type serverEntryClient interface {
	ListEntries(ctx context.Context, in *entryv1.ListEntriesRequest, opts ...grpc.CallOption) (*entryv1.ListEntriesResponse, error)
}

// serverAgentClient is the narrow slice of the SPIRE server Agent
// API this attestor needs (GetAgent by SPIFFE ID).
type serverAgentClient interface {
	GetAgent(ctx context.Context, in *agentv1.GetAgentRequest, opts ...grpc.CallOption) (*types.Agent, error)
}

// SpireServerAttestor verifies a workload against the SPIRE server
// instead of the local agent: entry exists + agent attested, not
// banned, SVID unexpired.
type SpireServerAttestor struct {
	entries serverEntryClient
	agents  serverAgentClient
	conn    *grpc.ClientConn // nil when clients are injected (tests)
	socket  string
}

// NewSpireServerAttestor returns an attestor over a live gRPC
// connection to the SPIRE server. The caller owns conn.
func NewSpireServerAttestor(conn *grpc.ClientConn, socket string) *SpireServerAttestor {
	return &SpireServerAttestor{
		entries: entryv1.NewEntryClient(conn),
		agents:  agentv1.NewAgentClient(conn),
		conn:    conn,
		socket:  socket,
	}
}

// NewSpireServerAttestorFromEnv dials the SPIRE server from the
// environment: SPIRE_SERVER_SOCKET (Unix socket, default
// /run/spire/sockets/server.sock) or SPIRE_SERVER_ADDR (host:port,
// insecure — dev only; the server must be configured to accept
// it). Production servers require an admin SVID for remote API
// access; wiring that mTLS is a follow-up — see docs/attestation.md.
func NewSpireServerAttestorFromEnv() (*SpireServerAttestor, error) {
	socket := os.Getenv("SPIRE_SERVER_SOCKET")
	if socket == "" {
		socket = "/run/spire/sockets/server.sock"
	}
	var target string
	var opts []grpc.DialOption
	opts = append(opts, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if addr := os.Getenv("SPIRE_SERVER_ADDR"); addr != "" {
		target = addr
	} else {
		target = "unix://" + socket
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := grpc.DialContext(ctx, target, opts...)
	if err != nil {
		return nil, fmt.Errorf("dial SPIRE server at %s: %w", target, err)
	}
	return NewSpireServerAttestor(conn, socket), nil
}

// Close closes the server connection (no-op for injected clients).
func (s *SpireServerAttestor) Close() error {
	if s.conn != nil {
		return s.conn.Close()
	}
	return nil
}

func (s *SpireServerAttestor) Name() string { return "spire-server" }

// AttestRemote verifies req.SPIFFEID against the SPIRE server.
// endpoint is ignored: the server is configured once, and it knows
// every host in the trust domain.
func (s *SpireServerAttestor) AttestRemote(ctx context.Context, _ string, req AttestRequest) (*Attestation, error) {
	td, path, err := splitSPIFFEID(req.SPIFFEID)
	if err != nil {
		return nil, err
	}
	id := &types.SPIFFEID{TrustDomain: td, Path: path}
	entries, err := s.entries.ListEntries(ctx, &entryv1.ListEntriesRequest{
		Filter: &entryv1.ListEntriesRequest_Filter{BySpiffeId: id},
	})
	if err != nil {
		return nil, fmt.Errorf("%w: SPIRE server entry lookup for %q: %v", ErrRemoteAttestationFailed, req.SPIFFEID, err)
	}
	if len(entries.GetEntries()) == 0 {
		return nil, fmt.Errorf("%w: no SPIRE entry for %q", ErrRemoteAttestationFailed, req.SPIFFEID)
	}
	agent, err := s.agents.GetAgent(ctx, &agentv1.GetAgentRequest{Id: id})
	if err != nil {
		return nil, fmt.Errorf("%w: SPIRE server agent lookup for %q: %v", ErrRemoteAttestationFailed, req.SPIFFEID, err)
	}
	if agent.GetBanned() {
		return nil, fmt.Errorf("%w: agent %q is banned on the SPIRE server", ErrRemoteAttestationFailed, req.SPIFFEID)
	}
	expires := time.Unix(agent.GetX509SvidExpiresAt(), 0)
	if !expires.IsZero() && !time.Now().Before(expires) {
		return nil, fmt.Errorf("%w: agent %q SVID expired at %v", ErrRemoteAttestationFailed, req.SPIFFEID, expires)
	}
	return &Attestation{
		SPIFFEID:   req.SPIFFEID,
		SVID:       SVID{SPIFFEID: req.SPIFFEID, Type: "x509", ExpiresAt: expires},
		Evidence:   map[string]string{"attestation_type": agent.GetAttestationType(), "server": s.socket},
		AttestedAt: time.Now(),
		Attestor:   "spire-server",
	}, nil
}

// --- HTTP peer attestor ---

// HTTPPeerAttestor asks a peer AIP server to attest through its
// local attestor: POST {endpoint}/v1/attest/remote with a bearer
// peer token (AIP_ATTEST_PEER_TOKEN). The peer returns the
// attestation without SVID bytes — credential material never
// leaves the host that owns it — and this client verifies the
// SPIFFE ID matches and the SVID has not expired.
type HTTPPeerAttestor struct {
	Token  string
	Client *http.Client
	// TLS is used when the endpoint is https; InsecureSkipVerify
	// is never set here — peers must present a valid certificate
	// (or run plain http on a private network, which the endpoint
	// URL itself declares).
}

// NewHTTPPeerAttestor returns a peer attestor using token for the
// peer endpoint's bearer auth.
func NewHTTPPeerAttestor(token string) *HTTPPeerAttestor {
	return &HTTPPeerAttestor{Token: token, Client: &http.Client{Timeout: 10 * time.Second}}
}

func (p *HTTPPeerAttestor) Name() string { return "http-peer" }

func (p *HTTPPeerAttestor) client() *http.Client {
	if p.Client != nil {
		return p.Client
	}
	return &http.Client{Timeout: 10 * time.Second}
}

// AttestRemote asks the peer at endpoint to attest req.SPIFFEID.
func (p *HTTPPeerAttestor) AttestRemote(ctx context.Context, endpoint string, req AttestRequest) (*Attestation, error) {
	if endpoint == "" {
		return nil, fmt.Errorf("%w: no peer endpoint for %q", ErrRemoteAttestationFailed, req.SPIFFEID)
	}
	if err := ValidateSPIFFEID(req.SPIFFEID); err != nil {
		return nil, err
	}
	body, _ := json.Marshal(map[string]string{"spiffe_id": req.SPIFFEID})
	u := strings.TrimSuffix(endpoint, "/") + "/v1/attest/remote"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if p.Token != "" {
		httpReq.Header.Set("Authorization", "Bearer "+p.Token)
	}
	resp, err := p.client().Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("%w: peer %s: %v", ErrRemoteAttestationFailed, endpoint, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: peer %s returned %d: %s", ErrRemoteAttestationFailed, endpoint, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var at Attestation
	if err := json.Unmarshal(raw, &at); err != nil {
		return nil, fmt.Errorf("%w: peer %s returned invalid attestation: %v", ErrRemoteAttestationFailed, endpoint, err)
	}
	if at.SPIFFEID != req.SPIFFEID {
		return nil, fmt.Errorf("%w: peer attested %q, want %q", ErrRemoteAttestationFailed, at.SPIFFEID, req.SPIFFEID)
	}
	if !at.SVID.ExpiresAt.IsZero() && !time.Now().Before(at.SVID.ExpiresAt) {
		return nil, fmt.Errorf("%w: peer attestation for %q expired at %v", ErrRemoteAttestationFailed, req.SPIFFEID, at.SVID.ExpiresAt)
	}
	if len(at.SVID.Raw) > 0 {
		return nil, fmt.Errorf("%w: peer returned SVID bytes (refused: credential material must not leave its host)", ErrRemoteAttestationFailed)
	}
	return &at, nil
}

var (
	_ RemoteAttestor = (*SpireServerAttestor)(nil)
	_ RemoteAttestor = (*HTTPPeerAttestor)(nil)
)
