# Attestation (SPIFFE / SPIRE) — v0.4d

Workload identity in this platform is a SPIFFE ID (`spiffe://<trust-domain>/<path>`).
Attestation is the proof that a workload really is that identity.

## What is real in v0.4d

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
- **Real SPIRE Workload API client** (`internal/attest/spire.go`,
  `SpireWorkloadAPI`): a genuine gRPC client for the SPIRE agent
  socket, built on the free Apache-2.0 go-spiffe library
  (`github.com/spiffe/go-spiffe/v2` v2.6.0). `FetchSVID` calls
  `FetchX509SVIDs` on the agent, finds the SVID for the requested
  ID, rejects it if expired or if the agent holds no SVID for that
  ID, and returns the PEM-encoded certificate chain (the private
  key never leaves the agent). Any failure — missing socket,
  non-gRPC socket, agent down — fails closed with an error; an
  SVID is never invented. `NewSpireAttestorFromEnv()` now wires
  this real client (socket from `SPIRE_AGENT_SOCKET`, default
  `/run/spire/sockets/agent.sock`).
- **SVID rotation** (`SVIDCache`): SPIRE rotates SVIDs automatically
  (default TTL 1h, rotated well before expiry). The server runs a
  background watcher on the agent's X.509 context stream
  (`WatchX509Context`) when `AIP_ATTESTOR=spire`; the cache keeps
  the latest SVID per SPIFFE ID and logs each rotation, so a
  long-lived session survives rotation without re-attestation.
  `SVIDCache.Apply` counts rotations and reports them via
  `OnRotate`.
- **`/v1/attest`** (Tenant Admin / SecOps): attest one agent by ID.
  Returns the attestation without SVID raw material. 501 when no
  attestor is configured, 502 when attestation fails — it never
  invents an attestation.

## Deploying real SPIRE

1. Run SPIRE server + agent on each node (see spiffe.io docs).
   The agent socket is usually `/run/spire/sockets/agent.sock`.
2. Register the agent workload (selector: container image, K8s
   namespace/service-account, or node) with its SPIFFE ID.
3. Set `AIP_ATTESTOR=spire` and
   `SPIRE_AGENT_SOCKET=/run/spire/sockets/agent.sock`.
4. Verify in staging: stop the agent / change the image and confirm
   Exchange is denied (`attestation_failed`); rotate the SVID and
   confirm Exchange keeps working (watch the server log for
   `spire: SVID rotated for ...`); check the audit log records
   attestation denials.

## What is still NOT tested live

There is no live SPIRE server or agent in the dev VM, so the real
client has **not** been tested against a real agent. What is
tested: the client fails closed against a missing socket and
against a Unix socket that accepts connections but speaks no gRPC
(`internal/attest/spire_test.go`), SVID rotation counting in the
cache, and the attestor wiring (attest returns 502 when the agent
is unreachable — verified in the live smoke test). The first deploy
against a real SPIRE agent is the live test; see step 4 above.

## Cross-host attestation (v1.3)

The Workload API only works on the workload's own host, so a
delegation chain whose hops run on several hosts needs a
server-side query. Two paths, both behind the `RemoteAttestor`
interface (`internal/attest/remote.go`):

### SPIRE server query (canonical)

`SpireServerAttestor` (spire-api-sdk v1.2.4, free Apache-2.0)
dials the SPIRE server and asks two questions about the hop's
SPIFFE ID: does an entry exist for it (`Entry/ListEntries`
filtered by SPIFFE ID), and is its agent live and attested
(`Agent/GetAgent`: not banned, X.509 SVID unexpired)? Both must
hold. That proves registration + live agent attestation on any
host in the trust domain. It does **not** prove a fresh SVID —
the server holds serials and expiries, not SVIDs; the fresh-SVID
check still happens on the workload's own host via the Workload
API.

Setup:

1. Run `spire-server` for the trust domain (see the SPIRE
   quickstart: `spire-server run -config server.conf`, with a
   datastore and a CA). Agents join with `spire-agent` and a
   join token / attestor; entries are created with
   `spire-server entry create -spiffeID <id> -parentID <agent> -selector ...`.
2. Point the platform at the server socket:
   `SPIRE_SERVER_SOCKET=/run/spire/sockets/server.sock`
   (default) and `AIP_ATTESTOR=spire-server`, or
   `AIP_REMOTE_ATTESTOR=spire-server` alongside a local attestor.
   The socket is local to the replica's host: in practice each
   replica host runs (or reaches over the private network) the
   same server. Remote TCP access (`SPIRE_SERVER_ADDR`) is
   insecure in this release and dev-only — production servers
   require an admin SVID for remote API access, and wiring that
   mTLS is a follow-up.
3. Register each agent's SPIFFE ID in the platform as usual;
   hops with an `attest_endpoint` are verified through the
   server, which ignores the endpoint (it knows every host).

The server client is **not** live-tested against a real server
in this VM (none exists here): it is tested against stub
entry/agent clients (`internal/attest/remote_test.go`) proving
the accept/refuse logic (no entry, banned, expired SVID). The
first deploy against a real server is the live test.

### HTTP peer attestation (no SPIRE server)

`HTTPPeerAttestor` asks a peer AIP server's
`POST /v1/attest/remote` endpoint, which attests through its
local attestor and returns the attestation. Auth is a bearer
peer token (`AIP_ATTEST_PEER_TOKEN`, constant-time compared;
the endpoint answers 501 when no token is configured). The
peer sets `AIP_REMOTE_ATTESTOR=http-peer` and the token; each
agent that runs on another host gets that host's base URL in
`attest_endpoint`.

Threat model: the reply carries no SVID bytes
(`Attestation.SVID.Raw` is `json:"-"`, and the endpoint nils it
before responding), so credential material never leaves its
host. The client verifies the SPIFFE ID matches and the SVID
has not expired, and refuses a mismatched or expired reply.
The peer token is a shared secret — rotate it like any other,
and only peer AIP servers over the private network (or TLS)
should hold it. This path is fully live-tested end to end
(`TestCrossHostAttestationViaPeer`: two real HTTP servers, good
token exchanges, wrong token and no-remote-attestor both
denied).

## What is still a stub

- JWT-SVIDs are not fetched (X.509 only); `FetchJWTSVID` /
  `ValidateJWTSVID` from the Workload API are not wired. mTLS
  with the X.509 SVID is the transport; JWT-SVIDs would be needed
  for services that cannot do mTLS.
- The SVID cache is a log/visibility aid: `Exchange` attests
  fresh on every call (via `FetchSVID`), it does not read the
  cache. That is deliberate — attestation is cheap against the
  local agent socket and fresh evidence beats a cached one.
- No SPIRE bundle verification on the gateway side yet (trust
  bundles are fetched by go-spiffe but not used to verify peer
  SVIDs in this release).
