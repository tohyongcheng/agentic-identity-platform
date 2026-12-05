# Secrets integration — free / open source only

No paid or enterprise tier is required to run any part of this
platform. Every secret backend below is free and open source (or a
cloud service's normal per-call API, with no platform licence).

## The rule

The **broker is the only reader of a secret provider**. Agents never
read secrets directly, never receive refresh tokens, and only ever
see a placeholder (`oa_cred_<name>_xxx`). The gateway injects the
real value at egress, for the granted destination only, and redacts
it from the response.

## `SecretProvider` interface

```go
type SecretProvider interface {
    Name() string
    Get(tenantID, name string) (Secret, error)
    MintLease(tenantID, agentID, kind string, ttl time.Duration) (Lease, error)
    Rotate(tenantID, name string) (Secret, error)
    Revoke(tenantID, id string) error
    RevokeAll(tenantID string) (int, error) // break-glass
    AuditLog() []AuditEvent
}
```

Every method audits (tenant, provider, action, allow/deny) and never
records a secret value.

## Backends

| Backend | Licence / cost | What it does here | What it does NOT do |
|---|---|---|---|
| `local` (default) | Built in, no external service | AES-256-GCM envelope encryption, per-tenant DEK, in-memory store; `Put`/`Get`/`Rotate`/`MintLease`/`Revoke`/`RevokeAll` | No external sync; secrets live in the platform's own vault |
| `infisical` | Infisical MIT core, self-hosted, free | Static secrets + rotation via the free-core HTTP API, machine-identity auth | **Infisical Advanced (paid) dynamic secrets are NOT used and NOT required.** `MintLease` is a short-lived lease wrapping the current value, enforced by this provider |
| `openbao` | OpenBao, MPL, Linux Foundation, Vault-compatible | KV v2 reads, **true dynamic secrets** (one credential per lease, revoked on expiry), namespaces, leases | No paid tier exists. Namespaces are free in OpenBao (Enterprise-only in Vault) |
| `cloud-aws` / `cloud-gcp` / `cloud-azure` | Cloud API per-call rates only, no platform licence | Read at request time by the broker only, via workload identity (IRSA / Workload Identity Federation / managed identity). Secret names are tenant-scoped: `tenants/<tenant>/<name>` | No long-lived cloud key is stored. The read-only fetcher cannot rotate — use the cloud's automatic rotation. No cloud SDK is bundled (stdlib only); production fetchers are reference code below |

## Configuration

```sh
AIP_SECRET_PROVIDER=local        # default; or infisical | openbao
AIP_INFISICAL_URL=https://infisical.example.com
AIP_INFISICAL_TOKEN=<machine-identity token>
AIP_INFISICAL_PROJECT_ID=<project>
AIP_INFISICAL_ENV=prod
AIP_OPENBAO_ADDR=https://openbao.example.com
AIP_OPENBAO_TOKEN=<token>
AIP_OPENBAO_DYNAMIC_MOUNT=database   # optional, for true dynamic creds
AIP_OPENBAO_NAMESPACE=tenants/acme   # optional, OpenBao namespaces are free
```

Cloud providers are selected with `AIP_SECRET_PROVIDER=cloud-aws`
etc. and a workload identity (e.g. `AWS_WEB_IDENTITY_TOKEN_FILE`
for IRSA). Without a configured workload identity and fetcher they
return a clear "not configured" error — they never fake a cloud read.

## Production fetchers (cloud, reference)

The `CloudProvider.Fetch` function is injected. A production
fetcher calls the cloud API with the workload token, e.g.:

- AWS: `POST https://secretsmanager.<region>.amazonaws.com/` with
  `X-Amz-Target: secretsmanager.GetSecretValue`, signed with SigV4
  using the IRSA token (exchange it for STS credentials first).
- GCP: `GET https://secretmanager.googleapis.com/v1/projects/<p>/secrets/<name>/versions/latest:access`
  with the Workload Identity Federation access token.
- Azure: `GET https://<vault>.vault.azure.net/secrets/<name>?api-version=7.4`
  with the managed-identity token.

These are reference patterns, not bundled code — the platform is
stdlib-only and ships no cloud SDK. Until a fetcher is wired, the
cloud provider is honestly "not configured".

## Rotation

- `local` / `infisical` / `openbao`: `Rotate` issues a new random
  value, bumps the version, and the old value stops being returned
  immediately — no restart.
- Cloud: rotation is performed by the cloud's automatic rotation
  service or the operator; `Rotate` returns an honest
  "not implemented" error rather than faking it.

## Key rotation and per-team DEKs (v0.4e)

The built-in vault now seals each team's refresh tokens under a
**per-team data encryption key (DEK)**, itself wrapped (envelope
encryption, AES-256-GCM) under the master key. Team isolation is
cryptographic, not just a `team_id` check: a token sealed under
team A cannot be decrypted by team B, even if the caller holds a
copy of the ciphertext — see `TestVaultCrossTeamDecryptionFails`.

- Ciphertext format (v0.4e): `"aipv2:" + base64(version || nonce || ct)`.
  The bare-base64 format from v0.1–v0.3 is **rejected** — those
  ciphertexts were in-process-only demo data, never persisted
  across versions in a supported deployment.
- `EncryptRefreshFor(tenantID, teamID, value)` / `DecryptRefreshFor`
  are team-scoped. The broker tries the agent's team, then the
  grant user's team, then an explicit tenant-level fallback (for
  connections sealed before teams existed).
- `RotateTeamDEK(tenantID, teamID)` retires the current DEK
  version; old versions stay decryptable until the leases they
  protect expire. No restart.
- `RotateMasterKey(newKey)` re-wraps **every** DEK under the new
  master key, no restart, and rolls back (restores the previous
  master) if any re-wrap fails.
- `ShredTeamKeys` / `ShredTenantKeys` delete the DEK material —
  crypto-shredding: every ciphertext under that team/tenant becomes
  permanently undecryptable, even with a full database copy.

API (Tenant Admin / SecOps only, audited as `key_rotate` /
`key_shred`, key material never returned or logged):

- `POST /v1/keys/rotate` — `{"tenant_id","team_id","kind":"team-dek"|"master","new_master_key"}`.
  Rotating a scope that has no DEK yet creates version 1.
- `POST /v1/keys/shred` — `{"tenant_id","team_id","scope":"team"|"tenant"}`.

## Shared DEK store (v1.4)

v0.4e kept per-team DEKs in memory only, so two replicas — each
with its own vault instance — could not decrypt each other's sealed
refresh tokens: replica B had never seen replica A's DEK. v1.4
persists every DEK version, still wrapped under the master key, in
Postgres (`dek_keys` table: `tenant_id`, `team_id`, `version`,
`wrapped BYTEA`, `retired`), whenever `DATABASE_URL` is set:

- `vault.DEKStore` is the persistence contract (`LoadDEKs` /
  `LoadAllDEKs` / `InsertDEK` / `UpdateDEK` / `DeleteDEKs` /
  `DeleteTenantDEKs`); `store.PostgresDEKStore` implements it.
  `cmd/server` attaches it to the vault for the Postgres store
  (`vault: shared DEK store (postgres)` in the startup log).
  Without Postgres (local/file mode) DEKs stay in memory only, as
  in v0.4e — a restart invalidates stored ciphertexts.
- Only wrapped DEKs are stored. The raw DEK and the master key
  never reach Postgres. A replica with the wrong master key loads
  the rows fine but its unwrap fails — the exchange fails closed
  with `vault decrypt failed` (live-tested).
- Concurrent creation is safe: `InsertDEK` is insert-if-absent
  (`ON CONFLICT (id) DO NOTHING`); the losing replica reloads and
  uses the winner's DEK, so two replicas racing to create the first
  DEK for a scope end up with exactly one.
- Rotation and master rotation persist: team-DEK rotation retires
  the old versions in the store and inserts the new one; master
  rotation reloads every persisted DEK (including ones other
  replicas created), re-wraps them all, and persists the new
  wrappings — a persist failure rolls the written rows back and
  leaves the master unchanged. Shredding deletes the persisted
  rows, so it crypto-shreds on every replica.
- The store is the source of truth on decrypt: with a store
  attached the vault reloads the scope from Postgres on every
  decrypt, so a shred by another replica takes effect immediately
  even on a replica with a warm cache. A store outage fails
  encrypt/rotate/decrypt closed rather than minting under an
  in-memory-only DEK other replicas could never decrypt.
- Upgrading: `Migrate` creates `dek_keys` on startup; no migration
  of DEK material is needed — in-memory DEKs from before the
  upgrade were already lost on restart by design.

Tests: `TestSharedDEKCrossReplicaDecrypt`,
`TestSharedDEKRotationAcrossReplicas`,
`TestSharedDEKMasterRotationAcrossReplicas`,
`TestSharedDEKShredAcrossReplicas`,
`TestSharedDEKConcurrentCreate`,
`TestSharedDEKWrongMasterKeyFailsClosed`,
`TestSharedDEKStoreFailureFailsClosed` (in-memory store double),
`TestPostgresDEKStoreFake` / `TestPostgresDEKStoreLive`,
`TestSharedDEKLiveTwoReplicas` (real Postgres 16), and
`TestTwoReplicaExchangeSharedDEK` (broker layer: replica A seals,
replica B exchanges). Live two-binary smoke test: replica A seeds
the demo connection, replica B exchanges the demo grant; a
wrong-master replica is refused.

## Break-glass

`POST /v1/secrets/revoke-all` (Tenant Admin / SecOps only) revokes
every lease and deletes/rotates every secret for the caller's
tenant, via the configured provider. It is audited as
`secret_revoke_all`.

## What is NOT required

- Infisical Advanced / any paid Infisical tier
- HashiCorp Vault Enterprise (namespaces, dynamic secrets and
  leases are free in OpenBao)
- Any paid secret-manager licence, paid OPA/Cedar tier, or paid
  sandbox provider tier
