// Package chain verifies sub-agent delegation chains (spec §6, P6).
// The broker, not the caller, verifies the chain: every hop must be a
// real, live grant for the same user and tenant, the leaf must be the
// grant the exchange is made under, and the effective permission is
// the intersection of every hop's permissions — a child can only
// narrow, never broaden, its parent's grant.
package chain

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/attest"
	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
)

// DefaultMaxDepth is the delegation depth limit when a tenant has not
// configured one (spec §6: SHOULD be 3, MUST be configurable).
const DefaultMaxDepth = 3

// MaxDepthLimit is the highest per-tenant depth a tenant admin may set.
const MaxDepthLimit = 10

var (
	ErrChainInvalid = errors.New("act_chain invalid")
	ErrChainDepth   = errors.New("delegation depth exceeds tenant maximum")
	ErrChainScope   = errors.New("requested permission exceeds effective chain permission")
)

// MaxDepthFor returns the tenant's configured delegation depth, with
// the spec default (3) when unset and clamping to [1, MaxDepthLimit].
func MaxDepthFor(t *store.Tenant) int {
	if t == nil || t.MaxDelegationDepth == 0 {
		return DefaultMaxDepth
	}
	if t.MaxDelegationDepth < 1 {
		return 1
	}
	if t.MaxDelegationDepth > MaxDepthLimit {
		return MaxDepthLimit
	}
	return t.MaxDelegationDepth
}

// VerifiedChain is the result of verifying an act_chain.
type VerifiedChain struct {
	// Agents is the verified hop list, root first, leaf last.
	Agents []string
	// EffectivePermissions is the intersection of every hop's live
	// grant permissions for this user — the only scopes the leaf
	// may mint. Never broader than any single hop.
	EffectivePermissions []string
	// Depth is len(Agents): 1 for a direct call (no chain supplied).
	Depth int
}

// livePermissions returns the union of the permissions of all live
// grants for one agent+user in this tenant, and whether any live
// grant exists at all.
func livePermissions(db store.Store, tenantID, userID, agentID string, now time.Time) ([]string, bool) {
	seen := map[string]bool{}
	var out []string
	found := false
	for _, g := range db.GrantsByAgent(agentID) {
		if g.TenantID != tenantID || g.UserID != userID || !g.Live(now) {
			continue
		}
		found = true
		for _, p := range g.Permissions {
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	return out, found
}

func intersect(a, b []string) []string {
	inB := map[string]bool{}
	for _, p := range b {
		inB[p] = true
	}
	var out []string
	for _, p := range a {
		if inB[p] {
			out = append(out, p)
		}
	}
	return out
}

// Verify checks an act_chain against the store. actChain is the
// caller-supplied hop list (agent IDs, root first, leaf last); an
// empty chain means a direct call by the root grant's agent.
// rootGrant is the grant the exchange is made under: the leaf hop
// must be rootGrant.AgentID, and every hop must be for the same
// user and tenant as rootGrant.
func Verify(db store.Store, tenant *store.Tenant, rootGrant *store.Grant, actChain []string, now time.Time) (*VerifiedChain, error) {
	return verify(db, tenant, rootGrant, actChain, now, nil)
}

// VerifyAttested is Verify plus per-hop attestation (v1.1, spec
// §5): every hop's registered SPIFFE ID is attested through the
// configured attestor, and the attestation must match the agent
// and not be expired. The leaf-only attestation the broker did
// before v1.1 proved the calling workload; this proves every hop
// in the delegation chain is a real, attested workload.
//
// Honest scope: attestation is only as strong as the attestor.
// With the SPIRE Workload API, the attestor can only fetch SVIDs
// for workloads on the same host/agent — a hop on another host
// cannot be attested this way and is refused. Cross-host hop
// attestation needs a SPIRE server-side query (verifying the
// hop's SVID against the trust bundle), which is a follow-up.
// With LocalAttestor (dev) the check proves the interface, not
// the workload — see docs/attestation.md.
func VerifyAttested(ctx context.Context, db store.Store, tenant *store.Tenant, rootGrant *store.Grant, actChain []string, now time.Time, attestor attest.Attestor) (*VerifiedChain, error) {
	if attestor == nil {
		return Verify(db, tenant, rootGrant, actChain, now)
	}
	return verify(db, tenant, rootGrant, actChain, now, attestor)
}

func verify(db store.Store, tenant *store.Tenant, rootGrant *store.Grant, actChain []string, now time.Time, attestor attest.Attestor) (*VerifiedChain, error) {
	maxDepth := MaxDepthFor(tenant)
	chain := actChain
	if len(chain) == 0 {
		chain = []string{rootGrant.AgentID}
	}
	if len(chain) > maxDepth {
		return nil, fmt.Errorf("%w: chain depth %d exceeds tenant maximum %d", ErrChainDepth, len(chain), maxDepth)
	}
	if chain[len(chain)-1] != rootGrant.AgentID {
		return nil, fmt.Errorf("%w: leaf agent %q is not the grant agent %q", ErrChainInvalid, chain[len(chain)-1], rootGrant.AgentID)
	}
	seen := map[string]bool{}
	var effective []string
	contributed := false
	for i, agentID := range chain {
		if seen[agentID] {
			return nil, fmt.Errorf("%w: agent %q appears twice (cycle)", ErrChainInvalid, agentID)
		}
		seen[agentID] = true
		agent, ok := db.Agent(agentID)
		if !ok {
			return nil, fmt.Errorf("%w: hop %d agent %q not registered", ErrChainInvalid, i, agentID)
		}
		if agent.TenantID != rootGrant.TenantID {
			return nil, fmt.Errorf("%w: hop %d agent %q is in another tenant", ErrChainInvalid, i, agentID)
		}
		if agent.Suspended {
			return nil, fmt.Errorf("%w: hop %d agent %q is suspended", ErrChainInvalid, i, agentID)
		}
		if attestor != nil {
			// Per-hop attestation (v1.1): the hop's registered
			// SPIFFE ID must attest, and the attestation must be
			// for that ID with a live SVID.
			at, err := attestor.Attest(context.Background(), attest.AttestRequest{SPIFFEID: agent.SPIFFEID})
			if err != nil {
				return nil, fmt.Errorf("%w: hop %d agent %q attestation failed: %v", ErrChainInvalid, i, agentID, err)
			}
			if at.SPIFFEID != agent.SPIFFEID {
				return nil, fmt.Errorf("%w: hop %d agent %q attested as %q", ErrChainInvalid, i, agentID, at.SPIFFEID)
			}
			if at.SVID.Expired(now) {
				return nil, fmt.Errorf("%w: hop %d agent %q SVID expired", ErrChainInvalid, i, agentID)
			}
		}
		perms, ok := livePermissions(db, rootGrant.TenantID, rootGrant.UserID, agentID, now)
		if !ok {
			return nil, fmt.Errorf("%w: hop %d agent %q has no live grant for this user", ErrChainInvalid, i, agentID)
		}
		// A hop whose live grants list no scopes imposes no scope
		// narrowing: an empty scope list is the identity element
		// of the intersection, not an empty set. Grants carry
		// their control in the named PermissionSet when no scopes
		// are listed (the seeded/demo grants do this).
		if len(perms) == 0 {
			continue
		}
		if !contributed {
			effective = perms
			contributed = true
		} else {
			effective = intersect(effective, perms)
		}
	}
	if contributed && len(effective) == 0 {
		return nil, fmt.Errorf("%w: chain permissions intersect to nothing", ErrChainScope)
	}
	if !contributed {
		// No hop stated any scopes: the effective set is the root
		// grant's own list (possibly empty — the provider decides).
		effective = rootGrant.Permissions
	}
	return &VerifiedChain{Agents: append([]string(nil), chain...), EffectivePermissions: effective, Depth: len(chain)}, nil
}
