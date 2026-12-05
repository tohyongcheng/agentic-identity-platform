# Proof tokens: DPoP, and WIMSE later (spec §5, §10)

A bearer token alone replays if stolen. A proof token binds the
token to the workload that holds the key, the HTTP method, the URL
and the access token itself — so a stolen token is useless without
the key.

## What ships now: DPoP (RFC 9449, Ed25519)

A DPoP proof is a JWT with header `typ: dpop+jwt`, `alg: EdDSA`,
and an embedded JWK (the gateway's Ed25519 public key), and
claims:

| Claim | Meaning |
|---|---|
| `htm` | HTTP method, e.g. `GET` |
| `htu` | Full URL, e.g. `https://api.github.com/repos` |
| `iat` | Issued at (unix seconds) |
| `jti` | Unique per proof — replayed JTIs are rejected |
| `ath` | `base64url(SHA-256(access token))` — binds the proof to one token |

Verification checks, in order: signature, key (must be the
gateway's key), method, URL, `ath`, freshness (≤60s old, 5s clock
skew), and replay (each `jti` usable exactly once within its
lifetime; expired JTIs are pruned so the store stays bounded).

## Where proofs are checked

1. **Exchange (presented proof, opt-in).** When
   `AIP_PROOF_ENFORCE=true` and a verifier is configured, every
   `POST /v1/exchange` must carry a `proof_token` bound to method
   `POST` and the requested audience. Without it (or with a proof
   for another audience, or a replayed proof) the exchange is
   denied with `proof_token_required` and audited. Default is
   **off**, so existing gateway clients keep working while they
   adopt proofs.
2. **Gateway injection (issued proof, always on when an issuer is
   configured).** When a gateway call describes its downstream
   method + URL, `Exchange` returns `dpop_proof` alongside the
   access token, bound to that method, URL and the token's hash.
   The gateway verifies the proof with
   `gateway.CallCheckedWithProof` **before** injecting the token;
   on failure it returns 403, audits `proof_verification_failed`,
   and never sends the token upstream. If proof issuance itself
   fails, the exchange fails rather than silently downgrading to
   bearer-only.

## Keys

One Ed25519 keypair per process, held by the broker (issuer) and
the gateway (verifier — it only needs the public half).

- `AIP_DPOP_KEY`: base64 32-byte seed for a stable key across
  restarts. Generate one with:
  `python3 -c "import os,base64;print(base64.b64encode(os.urandom(32)).decode())"`
- Unset: an ephemeral keypair is generated at startup. Proofs
  verify within this process only — acceptable, since they live
  ≤60s, but a restart invalidates outstanding proofs.
- In a split deployment (broker and gateway in different
  processes), give the gateway the public key only, via
  `ProofToken.PublicKey()` (JWK: `kty OKP`, `crv Ed25519`, `x`).

## The interface (WIMSE later)

`internal/proof.ProofToken` is the seam: `Issue(claims)` /
`Verify(token, expected)` / `Type()` / `PublicKey()`. The broker
and gateway only ever see the interface, never a token format.
A WIMSE proof token (IETF WIMSE / AIMS) plugs into the same
interface later — the DPoP implementation is deliberately the
only concrete one today, and no WIMSE token is faked.

## Exception tokens (CLI/SDK path)

Some CLIs and SDKs cannot work through the gateway proxy. They
are a **documented exception**, not a default (spec §2, §10):

- `POST /v1/tokens/exception` — 5–15 min TTL (default 10),
  scopes narrowed to a **subset** of the grant (empty or
  over-broad scopes are refused), written justification required,
  review date (default 30 days), mint logged in the audit log.
- DPoP-bound when the caller supplies `public_key_x` (base64url
  Ed25519 public key). The CLI signs its own proofs with the
  matching private key; `POST
  /v1/tokens/exceptions/{id}/verify-proof` verifies a proof
  against the recorded key.
- The token value is returned **once** and never persisted — only
  its SHA-256 hash is stored.
- Auto-revoked on session end, agent suspension, user
  deprovisioning and grant revocation.
- Listed in the agent registry:
  `GET /v1/tokens/exceptions?agent_id=<id>` (tenant-scoped;
  agent owners see only their own agents).
- `POST /v1/tokens/exceptions/{id}/revoke` revokes one.

Non-DPoP exceptions are bearer tokens by design — that is why
they carry a review date and a short TTL. Prefer DPoP-bound
exceptions wherever the CLI supports it.

## What is NOT done yet

- WIMSE proof tokens (interface ready, no implementation).
- Multi-replica replay store: the seen-JTI store is in-memory
  per process, so a proof could replay once per replica in a
  multi-replica deployment. A shared store is a v1.0 item.
- `ath` is not enforced on the exception-verify endpoint (the
  endpoint verifies key ownership; the downstream service should
  additionally check `ath` against the presented token).
- No per-agent key rotation: the DPoP keypair is per process,
  not per agent. Per-agent keys are a v1.0 item.
