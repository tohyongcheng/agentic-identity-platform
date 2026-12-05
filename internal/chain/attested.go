// Per-hop attestation (v1.3, spec §5/§6).
//
// Verify checks grants and permissions; it says nothing about
// whether the workloads behind the hops are really who they claim
// to be. VerifyAttested adds that: every hop's registered SPIFFE
// ID must attest, and the attestation must match the agent and not
// be expired.
//
// Routing is per hop, by the agent's AttestEndpoint:
//
//   - Empty endpoint: this host. The local attestor (SPIRE
//     Workload API, or LocalAttestor in dev) attests.
//   - Non-empty endpoint: another host. The RemoteAttestor asks
//     that peer (HTTP peer attestation) — or, when the remote
//     attestor is a SpireServerAttestor, the SPIRE server, which
//     knows every host in the trust domain and ignores the
//     endpoint. A hop that cannot be attested on its host is
//     refused; cross-host hops are no longer refused outright
//     (that was the v1.1 same-host limitation).
//
// With a nil local attestor and a nil remote attestor this is
// Verify unchanged (no attestation enforcement, v0.1 behaviour).
package chain

import (
	"context"
	"fmt"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/attest"
	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
)

// VerifyAttested is Verify plus per-hop attestation. local may be
// nil (no local attestation); remote may be nil (no remote
// attestation — a hop with an AttestEndpoint is then refused).
func VerifyAttested(db store.Store, tenant *store.Tenant, rootGrant *store.Grant, actChain []string, now time.Time, local attest.Attestor, remote attest.RemoteAttestor) (*VerifiedChain, error) {
	verified, err := Verify(db, tenant, rootGrant, actChain, now)
	if err != nil {
		return nil, err
	}
	if local == nil && remote == nil {
		return verified, nil
	}
	for i, agentID := range verified.Agents {
		agent, ok := db.Agent(agentID)
		if !ok {
			// Verify already checked this; unreachable, but fail
			// closed rather than assume.
			return nil, fmt.Errorf("%w: hop %d agent %q disappeared during attestation", ErrChainInvalid, i, agentID)
		}
		var at *attest.Attestation
		if agent.AttestEndpoint != "" {
			if remote == nil {
				return nil, fmt.Errorf("%w: hop %d agent %q runs on another host (%s) but no remote attestor is configured", ErrChainInvalid, i, agentID, agent.AttestEndpoint)
			}
			at, err = remote.AttestRemote(context.Background(), agent.AttestEndpoint, attest.AttestRequest{SPIFFEID: agent.SPIFFEID})
			if err != nil {
				return nil, fmt.Errorf("%w: hop %d agent %q remote attestation failed: %v", ErrChainInvalid, i, agentID, err)
			}
		} else {
			if local == nil {
				// No local attestor configured: a local hop cannot
				// be attested, but attestation is not enforced for
				// it — same as Verify. (The broker only calls
				// VerifyAttested when an attestor is configured.)
				continue
			}
			at, err = local.Attest(context.Background(), attest.AttestRequest{SPIFFEID: agent.SPIFFEID})
			if err != nil {
				return nil, fmt.Errorf("%w: hop %d agent %q attestation failed: %v", ErrChainInvalid, i, agentID, err)
			}
		}
		if at.SPIFFEID != agent.SPIFFEID {
			return nil, fmt.Errorf("%w: hop %d agent %q attested as %q", ErrChainInvalid, i, agentID, at.SPIFFEID)
		}
		if !at.SVID.ExpiresAt.IsZero() && !now.Before(at.SVID.ExpiresAt) {
			return nil, fmt.Errorf("%w: hop %d agent %q attestation expired at %v", ErrChainInvalid, i, agentID, at.SVID.ExpiresAt)
		}
	}
	return verified, nil
}
