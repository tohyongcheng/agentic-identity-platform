package attest

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	agentv1 "github.com/spiffe/spire-api-sdk/proto/spire/api/server/agent/v1"
	entryv1 "github.com/spiffe/spire-api-sdk/proto/spire/api/server/entry/v1"
	"github.com/spiffe/spire-api-sdk/proto/spire/api/types"
	"google.golang.org/grpc"
)

// stubEntryClient returns a fixed entry list for the SPIFFE ID it
// is configured with.
type stubEntryClient struct {
	entries []*types.Entry
	err     error
}

func (s *stubEntryClient) ListEntries(ctx context.Context, in *entryv1.ListEntriesRequest, opts ...grpc.CallOption) (*entryv1.ListEntriesResponse, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &entryv1.ListEntriesResponse{Entries: s.entries}, nil
}

type stubAgentClient struct {
	agent *types.Agent
	err   error
}

func (s *stubAgentClient) GetAgent(ctx context.Context, in *agentv1.GetAgentRequest, opts ...grpc.CallOption) (*types.Agent, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.agent, nil
}

func containsBytes(haystack, needle []byte) bool { return bytes.Contains(haystack, needle) }

func TestSpireServerAttestorLiveAgent(t *testing.T) {
	a := &SpireServerAttestor{
		entries: &stubEntryClient{entries: []*types.Entry{{SpiffeId: &types.SPIFFEID{TrustDomain: "example.org", Path: "/agent/a"}}}},
		agents: &stubAgentClient{agent: &types.Agent{
			Id:              &types.SPIFFEID{TrustDomain: "example.org", Path: "/agent/a"},
			AttestationType: "k8s", X509SvidExpiresAt: time.Now().Add(time.Hour).Unix(),
		}},
		socket: "/run/spire/sockets/server.sock",
	}
	at, err := a.AttestRemote(context.Background(), "", AttestRequest{SPIFFEID: "spiffe://example.org/agent/a"})
	if err != nil {
		t.Fatalf("attest live agent: %v", err)
	}
	if at.SPIFFEID != "spiffe://example.org/agent/a" || at.Attestor != "spire-server" {
		t.Fatalf("unexpected attestation: %+v", at)
	}
}

func TestSpireServerAttestorRefusals(t *testing.T) {
	live := &types.Agent{
		Id:              &types.SPIFFEID{TrustDomain: "example.org", Path: "/agent/a"},
		AttestationType: "k8s", X509SvidExpiresAt: time.Now().Add(time.Hour).Unix(),
	}
	cases := []struct {
		name    string
		entries *stubEntryClient
		agents  *stubAgentClient
	}{
		{"no entry", &stubEntryClient{}, &stubAgentClient{agent: live}},
		{"banned agent", &stubEntryClient{entries: []*types.Entry{{}}}, &stubAgentClient{agent: &types.Agent{Banned: true, X509SvidExpiresAt: time.Now().Add(time.Hour).Unix()}}},
		{"expired svid", &stubEntryClient{entries: []*types.Entry{{}}}, &stubAgentClient{agent: &types.Agent{X509SvidExpiresAt: time.Now().Add(-time.Hour).Unix()}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := &SpireServerAttestor{entries: tc.entries, agents: tc.agents}
			if _, err := a.AttestRemote(context.Background(), "", AttestRequest{SPIFFEID: "spiffe://example.org/agent/a"}); err == nil {
				t.Fatalf("expected refusal, got attestation")
			}
		})
	}
}

func TestHTTPPeerAttestor(t *testing.T) {
	want := Attestation{
		SPIFFEID:   "spiffe://example.org/agent/b",
		SVID:       SVID{SPIFFEID: "spiffe://example.org/agent/b", Type: "local-dev", ExpiresAt: time.Now().Add(time.Hour)},
		AttestedAt: time.Now(),
		Attestor:   "local-dev",
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer peer-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["spiffe_id"] != want.SPIFFEID {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(want)
	}))
	defer srv.Close()

	p := NewHTTPPeerAttestor("peer-token")
	at, err := p.AttestRemote(context.Background(), srv.URL, AttestRequest{SPIFFEID: want.SPIFFEID})
	if err != nil {
		t.Fatalf("peer attest: %v", err)
	}
	if at.SPIFFEID != want.SPIFFEID {
		t.Fatalf("attested %q, want %q", at.SPIFFEID, want.SPIFFEID)
	}

	// Wrong token is refused.
	pBad := NewHTTPPeerAttestor("wrong")
	if _, err := pBad.AttestRemote(context.Background(), srv.URL, AttestRequest{SPIFFEID: want.SPIFFEID}); err == nil {
		t.Fatalf("expected refusal with wrong token")
	}
	// SVID bytes never leave the host: the Attestation JSON
	// encoding omits Raw (json:"-"), so even a peer that tried to
	// leak credential material cannot — the bytes do not survive
	// the wire format. Assert that directly.
	leaky := want
	leaky.SVID.Raw = []byte("-----BEGIN CERTIFICATE-----\nleaked\n")
	raw, _ := json.Marshal(leaky)
	if len(raw) == 0 || containsBytes(raw, []byte("leaked")) {
		t.Fatalf("attestation JSON contains SVID bytes: %s", raw)
	}
	// A peer that attests a different SPIFFE ID is refused.
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mismatch := want
		mismatch.SPIFFEID = "spiffe://example.org/agent/other"
		_ = json.NewEncoder(w).Encode(mismatch)
	}))
	defer other.Close()
	if _, err := p.AttestRemote(context.Background(), other.URL, AttestRequest{SPIFFEID: want.SPIFFEID}); err == nil {
		t.Fatalf("expected refusal on SPIFFE ID mismatch")
	}
}
