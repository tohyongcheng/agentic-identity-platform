// Package attest — SPIRE Workload API client (v0.4d, spec §5).
//
// SpireWorkloadAPI is a REAL gRPC client for the SPIRE agent Workload
// API, built on the free, Apache-2.0 go-spiffe library
// (github.com/spiffe/go-spiffe/v2). It fetches X.509 SVIDs from the
// agent socket and watches them for rotation. There is no hand-rolled
// proto and no invented SVID: every SVID comes from the agent, is
// checked against the requested SPIFFE ID, and is rejected if expired
// or mismatched. If the agent is unreachable, every call fails closed.
//
// SVID rotation: SPIRE rotates SVIDs automatically (default TTL 1h,
// rotated well before expiry). SVIDCache subscribes to the agent's
// X.509 context stream and keeps the latest SVID per SPIFFE ID, so
// a long-lived session survives rotation without re-attestation —
// the cache records each rotation, and Attest always uses the
// freshest SVID the agent has issued.
package attest

import (
	"context"
	"encoding/pem"
	"fmt"
	"sync"
	"time"

	"github.com/spiffe/go-spiffe/v2/workloadapi"
)

// DefaultSpireSocket is the SPIRE agent socket when SPIRE_AGENT_SOCKET
// is unset (the agent default, and the workloadapi default).
const DefaultSpireSocket = "/run/spire/sockets/agent.sock"

// SpireWorkloadAPI is a WorkloadAPI backed by a real SPIRE agent.
// It is safe for concurrent use; the underlying gRPC client is
// created lazily on first use so a missing agent does not fail
// construction — it fails the first FetchSVID / Watch call instead.
type SpireWorkloadAPI struct {
	SocketPath string

	mu     sync.Mutex
	client *workloadapi.Client
	// newClient is injectable for tests (a fake gRPC client).
	// Nil means workloadapi.New with the socket address.
	newClient func(ctx context.Context, addr string) (*workloadapi.Client, error)
}

// NewSpireWorkloadAPI returns a real SPIRE Workload API client for
// the agent socket at socketPath ("" => DefaultSpireSocket).
func NewSpireWorkloadAPI(socketPath string) *SpireWorkloadAPI {
	if socketPath == "" {
		socketPath = DefaultSpireSocket
	}
	return &SpireWorkloadAPI{SocketPath: socketPath}
}

// Addr returns the Workload API address ("unix://<socket>").
func (a *SpireWorkloadAPI) Addr() string { return "unix://" + a.SocketPath }

func (a *SpireWorkloadAPI) clientFor(ctx context.Context) (*workloadapi.Client, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.client != nil {
		return a.client, nil
	}
	mk := a.newClient
	if mk == nil {
		mk = func(ctx context.Context, addr string) (*workloadapi.Client, error) {
			return workloadapi.New(ctx, workloadapi.WithAddr(addr))
		}
	}
	c, err := mk(ctx, a.Addr())
	if err != nil {
		return nil, fmt.Errorf("spire workload API: connect to %s: %w", a.Addr(), err)
	}
	a.client = c
	return c, nil
}

// Close closes the underlying gRPC client, if any.
func (a *SpireWorkloadAPI) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.client == nil {
		return nil
	}
	err := a.client.Close()
	a.client = nil
	return err
}

// FetchSVID fetches the X.509 SVID for spiffeID from the SPIRE
// agent. It fails closed on every error: agent unreachable, no SVID
// for the requested ID, or an expired SVID. The returned SVID's Raw
// is the PEM-encoded certificate chain (leaf first); the private key
// is never returned — it stays in the agent.
func (a *SpireWorkloadAPI) FetchSVID(ctx context.Context, spiffeID string) (SVID, map[string]string, error) {
	if err := ValidateSPIFFEID(spiffeID); err != nil {
		return SVID{}, nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c, err := a.clientFor(ctx)
	if err != nil {
		return SVID{}, nil, err
	}
	svids, err := c.FetchX509SVIDs(ctx)
	if err != nil {
		return SVID{}, nil, fmt.Errorf("spire workload API: fetch X509 SVIDs: %w", err)
	}
	for _, s := range svids {
		if s.ID.String() != spiffeID {
			continue
		}
		if len(s.Certificates) == 0 {
			return SVID{}, nil, fmt.Errorf("spire returned an SVID for %q with no certificates", spiffeID)
		}
		leaf := s.Certificates[0]
		if time.Now().After(leaf.NotAfter) {
			return SVID{}, nil, fmt.Errorf("spire returned an expired SVID for %q (expired %s)", spiffeID, leaf.NotAfter)
		}
		var raw []byte
		for _, cert := range s.Certificates {
			raw = append(raw, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})...)
		}
		td, _ := TrustDomain(spiffeID)
		return SVID{
				SPIFFEID:  spiffeID,
				Type:      "x509",
				ExpiresAt: leaf.NotAfter,
				Raw:       raw,
			}, map[string]string{
				"trust_domain": td,
				"serial":       leaf.SerialNumber.String(),
				"not_after":    leaf.NotAfter.Format(time.RFC3339),
			}, nil
	}
	return SVID{}, nil, fmt.Errorf("spire agent holds no SVID for %q (workload not registered for this identity?)", spiffeID)
}

// svidWatcher adapts a callback to workloadapi.X509ContextWatcher.
type svidWatcher struct {
	onUpdate func(map[string]SVID)
	onError  func(error)
}

func (w svidWatcher) OnX509ContextUpdate(x *workloadapi.X509Context) {
	out := make(map[string]SVID, len(x.SVIDs))
	for _, s := range x.SVIDs {
		if len(s.Certificates) == 0 {
			continue
		}
		leaf := s.Certificates[0]
		var raw []byte
		for _, cert := range s.Certificates {
			raw = append(raw, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})...)
		}
		out[s.ID.String()] = SVID{SPIFFEID: s.ID.String(), Type: "x509", ExpiresAt: leaf.NotAfter, Raw: raw}
	}
	w.onUpdate(out)
}

func (w svidWatcher) OnX509ContextWatchError(err error) { w.onError(err) }

// WatchX509 subscribes to the agent's X.509 context stream and
// calls onUpdate with the full SVID map on every update (including
// rotations). It blocks until ctx is cancelled or the stream errors;
// onError is called for stream errors. Callers normally run it in a
// goroutine and feed an SVIDCache.
func (a *SpireWorkloadAPI) WatchX509(ctx context.Context, onUpdate func(map[string]SVID), onError func(error)) error {
	c, err := a.clientFor(ctx)
	if err != nil {
		return err
	}
	return c.WatchX509Context(ctx, svidWatcher{onUpdate: onUpdate, onError: onError})
}

// SVIDCache is a thread-safe cache of the latest SVID per SPIFFE ID,
// fed by WatchX509. Apply records a rotation whenever an SVID's
// expiry changes for an ID already in the cache.
type SVIDCache struct {
	mu         sync.RWMutex
	svids      map[string]SVID
	lastUpdate time.Time
	rotations  int
	// OnRotate, when set, is called (outside the lock) for each
	// rotation detected by Apply.
	OnRotate func(id string, old, new SVID)
}

// NewSVIDCache returns an empty cache.
func NewSVIDCache() *SVIDCache { return &SVIDCache{svids: map[string]SVID{}} }

// Get returns the cached SVID for id, if any.
func (c *SVIDCache) Get(id string) (SVID, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	s, ok := c.svids[id]
	return s, ok
}

// Apply replaces the cache with svids, counting rotations.
func (c *SVIDCache) Apply(svids map[string]SVID) {
	var rotated []struct {
		id       string
		old, new SVID
	}
	c.mu.Lock()
	for id, s := range svids {
		if old, ok := c.svids[id]; ok && !old.ExpiresAt.Equal(s.ExpiresAt) {
			c.rotations++
			rotated = append(rotated, struct {
				id       string
				old, new SVID
			}{id, old, s})
		}
	}
	c.svids = svids
	c.lastUpdate = time.Now()
	c.mu.Unlock()
	for _, r := range rotated {
		if c.OnRotate != nil {
			c.OnRotate(r.id, r.old, r.new)
		}
	}
}

// Rotations returns how many SVID rotations Apply has observed.
func (c *SVIDCache) Rotations() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.rotations
}

// LastUpdate returns when the cache was last refreshed.
func (c *SVIDCache) LastUpdate() time.Time {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.lastUpdate
}

// Watch runs WatchX509 against api, feeding this cache. It blocks
// until ctx is cancelled or the stream errors.
func (c *SVIDCache) Watch(ctx context.Context, api *SpireWorkloadAPI) error {
	return api.WatchX509(ctx, c.Apply, func(err error) {
		// Stream errors are surfaced by WatchX509's return value;
		// the watcher callback is a no-op hook for logging.
		_ = err
	})
}
