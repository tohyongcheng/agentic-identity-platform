# Sub-agent delegation chains (v0.4e, spec §6 / P6)

A sub-agent's grant is the intersection of its parent's grant and its
own capability — never broader. In v0.4e the broker **verifies** the
delegation chain itself; `act_chain` is never trusted from the caller.

## What is verified

`POST /v1/exchange` takes `act_chain`: agent IDs, root first, leaf
last. An empty chain means a direct call by the grant's agent.

For every hop the broker checks, in `internal/chain`:

1. The agent is registered, in the same tenant as the grant, and not
   suspended.
2. The agent holds at least one **live** grant (not revoked, not
   expired) for the same user as the root grant.
3. No agent appears twice (no cycles).
4. The leaf hop is the grant's agent — the exchange is made under
   that grant, so the chain must end there.
5. Chain length is within the tenant's delegation depth limit
   (below).

Any failure denies the exchange and is audited
(`chain verification failed: ...`).

## Effective permission = intersection

The token is minted with the **intersection** of every hop's live
grant permissions, not with the root grant's permissions alone, and
the result reports it as `effective_permissions`. A child that asks
for a broader scope than the intersection allows is denied
(`scope_exceeds_grant` on the named permission set, as before).

One subtlety: a hop whose live grants list **no scopes** imposes no
narrowing — an empty scope list is the identity element of the
intersection, not an empty set. Grants carry their control in the
named `permission_set` when no scopes are listed (the seeded/demo
grants do this). Only when two hops state *disjoint non-empty*
scope sets does the intersection come out empty, and that chain is
denied.

## Delegation depth, per tenant

`Tenant.MaxDelegationDepth` (spec §6: SHOULD be 3, MUST be
configurable per tenant). 0 = spec default 3; values are clamped to
[1, 10].

- `POST /v1/tenants` accepts `max_delegation_depth`.
- `PUT /v1/tenants/{id}` (Tenant Admin / SecOps, own tenant) updates
  it. The change is audited as `tenant_update`.
- Stored in Postgres (`tenants.max_delegation_depth`, added with
  `ADD COLUMN IF NOT EXISTS`).

## Audit

Every audit record carries the full **verified** chain — including
for direct calls, where the chain is the one-hop `[grant agent]`.
A forged chain never reaches the audit log as a verified chain: the
denial is audited with the caller's supplied chain and the reason.

## What is still not verified

- Chain hops are verified against **live grants**, not per-hop
  session tokens. A hop proves "this agent holds a live grant for
  this user", not "this hop is running in a live session". Per-hop
  session binding is a v1.0 item.
- **Per-hop attestation (v1.1, cross-host in v1.3).** `VerifyAttested` checks each
  hop's registered SPIFFE ID through the attestor and refuses a
  hop that cannot be attested or whose SVID is expired; the broker
  calls it whenever an attestor is configured. Same-host via the
  SPIRE Workload API (v1.1); cross-host via a SPIRE server-side
  query or HTTP peer attestation (v1.3) — see below.
- The named `permission_set` is still checked by equality against
  the root grant. A registry of named permission sets with
  subset relations (so a child can request a strictly narrower
  named set) is a follow-up — see `docs/roadmap.md`.

## Per-hop attestation (v1.3)

`chain.VerifyAttested` is `Verify` plus attestation of every hop.
The broker calls it whenever an attestor (local or remote) is
configured; with neither configured it behaves exactly like
`Verify` (no attestation enforcement, v0.1 behaviour).

Routing is per hop, by the agent's `attest_endpoint` field
(`Agent.AttestEndpoint`, persisted in the agents table):

- Empty endpoint: this host. The local attestor (SPIRE Workload
  API, or `LocalAttestor` in dev) attests, as before.
- Non-empty endpoint: another host. The `RemoteAttestor` asks
  that peer — HTTP peer attestation (`POST /v1/attest/remote`,
  bearer `AIP_ATTEST_PEER_TOKEN`) or the SPIRE server, which
  knows every host in the trust domain and ignores the endpoint.
  A hop that cannot be attested on its host is refused; a hop
  with an endpoint and no remote attestor configured is refused
  rather than silently unattested.

This closes the v1.1 same-host limitation: v1.1's per-hop
attestation (unmerged branch) could only attest workloads on the
same host as the SPIRE agent, and refused cross-host hops. v1.3
attests them through the server-side query instead. See
`docs/attestation.md` for the SPIRE server setup and the peer
endpoint's threat model (no SVID bytes ever cross the wire).

## Version reconciliation

v0.4e is version **0.4.3**. The v0.4 sub-branches bumped versions
independently and inconsistently: v0.4b → 0.4.1, v0.4d → 0.4.2,
v0.4c stayed at 0.4.0. When merging the v0.4 branches in order,
take the highest version seen and bump once per merge:
0.4.1 (v0.4b) → 0.4.2 (v0.4d) → 0.4.3 (v0.4e); v0.4c's 0.4.0 is
stale and must not win a merge. The version lives in
`internal/observability.Version`, `openapi.yaml`, and the Helm
chart (`Chart.yaml` version/appVersion, `values.yaml` image tag).
