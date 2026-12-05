# Attestation (SPIFFE / SPIRE) — v0.2

Workload identity in this platform is a SPIFFE ID (`spiffe://<trust-domain>/<path>`).
Attestation is the proof that a workload really is that identity.

## What is real in v0.2

- **SPIFFE ID validation** (`internal/attest`): `ValidateSPIFFEID`
  rejects malformed IDs (wrong scheme, empty path, `..` segments,
  upper-case trust domain, query/fragment). `TrustDomain` extracts
  the trust domain.
- **Attestor interface**: `Attest(ctx, AttestRequest) (*Attestation, error)`.
  An attestation carries the SPIFFE ID, an SVID (type + expiry, raw
  material never returned by the API), evidence, and the attestor name.
- **Broker enforcement**: when a Broker has an Attestor, every
  Exchange attests the agent and denies (and audits) the exchange
  unless the attested SPIFFE ID matches the agent's registered ID.
- **LocalAttestor** (`AIP_ATTESTOR=local`): development only. Every
  attestation it produces is labelled `local-dev` with a warning
  that it is NOT real attestation.
- **`/v1/attest`** (Tenant Admin / SecOps): attest one agent by ID.
  Returns the attestation without SVID raw material. 501 when no
  attestor is configured — it never invents an attestation.

## What is a stub (honest)

`SpireAttestor` (`AIP_ATTESTOR=spire`, `SPIRE_AGENT_SOCKET`) checks
the SPIRE agent socket exists and is dialable, validates the SPIFFE
ID, then delegates the SVID fetch to an injected `WorkloadAPI`
client. **There is no gRPC Workload API client in this repo yet**
(stdlib-only Go, no gRPC dependency), so with no client injected it
returns `ErrNotImplemented` — it never invents an SVID. Tests inject
a fake `WorkloadAPI` to prove the interface end to end.

## Deploying real SPIRE (next step)

1. Run SPIRE server + agent on each node (see spiffe.io docs).
   The agent socket is usually `/run/spire/sockets/agent.sock`.
2. Register the agent workload (selector: container image, K8s
   namespace/service-account, or node) with its SPIFFE ID.
3. Implement a `WorkloadAPI` client for the SPIRE Workload API
   (gRPC, `spiffe-workload-api` proto) and inject it into
   `SpireAttestor`. The interface is one method:
   `FetchSVID(ctx, spiffeID) (SVID, evidence, error)`.
4. Set `AIP_ATTESTOR=spire` and `SPIRE_AGENT_SOCKET=/run/spire/sockets/agent.sock`.
5. Verify in staging: stop the agent / change the image and confirm
   Exchange is denied; rotate the SVID and confirm Exchange keeps
   working; check the audit log records attestation denials.

Until step 3 is done, do not claim SPIRE attestation in production.
Use `AIP_ATTESTOR=local` only for development, or leave the
attestor unset (v0.1 behaviour: SPIFFE IDs are modelled as strings,
no attestation enforcement).
