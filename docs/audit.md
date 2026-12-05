# Signed audit log + SIEM export (spec §11, v0.4c)

Every policy decision and token exchange writes one immutable audit
record. Since v0.4c those records are **hash-chained per tenant** and
**exportable to a SIEM in near real time**. Before v0.4c the audit log
was a plain JSON file / Postgres rows: a compromised host could
rewrite history and nothing would notice. Now it can still rewrite
the file — but the next verification fails, and the broken link is
named.

## The chain

- One chain per tenant, not one global chain. A tenant's events
  verify, prune and export independently of every other tenant's.
- Each event carries `seq` (per-tenant, 1-based), `prev_hash`
  (the hash of the previous event for this tenant, `""` for the
  genesis event) and `hash` (SHA-256 over a canonical encoding of
  the event, including `prev_hash` and `seq`).
- `AuditAppend` always (re)chains an event: it assigns `seq`,
  `prev_hash` and `hash` from the store's current per-tenant head.
  Callers never set them.
- Hashing is deterministic across stores: timestamps are truncated
  to microseconds (Postgres `timestamptz` resolution) in UTC, and
  arguments are canonical JSON with sorted map keys. A hash
  computed at append time still verifies after a Postgres or JSON
  file round-trip.
- Arguments are redacted before hashing (`store.RedactArguments`):
  secret-looking keys become `"[redacted]"`, so the hash commits to
  the record that is actually stored and exported — never to a
  secret value.

## Audit record (spec §11 schema)

`id, timestamp, tenant_id, actor, subject, act_chain, grant_id,
permission_set, token_expires_at, approver, arguments (redacted),
data_classification, action, tool, destination, decision, detail,
seq, prev_hash, hash`.

- `permission_set` — the named permission set the call was made under.
- `token_expires_at` — expiry of the token minted by the call, when one was minted.
- `approver` — the human who released a stepped-up call (only on
  `approval_approved` / `approval_denied`).
- `arguments` — the call's arguments, redacted.
- `data_classification` — of the target data, when the caller knows it.

## Verification

```
GET /v1/audit/verify?tenant_id=<id>     # tenant_id "" = all tenants (admin/auditor only)
→ 200 {"verified":true,"tenant_id":"…","head":"<sha256>","count":123}
→ 409 {"verified":false,"tenant_id":"…","head":"…","count":123,
       "error":"audit chain broken at event evt_… (seq 42): hash mismatch — event was modified after it was chained"}
```

Verification checks, in chain order: sequence continuity, `prev_hash`
linkage, and that every hash recomputes. A modified, dropped,
reordered or stripped event fails, and the error names the first
broken link. Non-admins are forced onto their own tenant.

Verify from the shell after any incident:

```sh
curl -s -b cookies.txt "http://localhost:8080/v1/audit/verify?tenant_id=acme"
```

## Retention and pruning

- Default retention is **90 days** (`store.DefaultAuditRetentionDays`).
  A tenant may set its own schedule (`audit_retention_days` on the
  tenant record, or `POST /v1/audit/prune {"tenant_id","retention_days":180}`).
- `POST /v1/audit/prune {"tenant_id":"…","before":"2026-01-01T00:00:00Z"}`
  (Admin / SecOps) deletes that tenant's events older than `before`
  and returns `{"pruned": N}`. The prune itself is audited.
- Pruning keeps a **retention anchor**: the hash (and sequence) of
  the last pruned event, stored per tenant (`audit_anchors` in
  Postgres, in-memory map in the file DB). The first retained event
  links to the anchor, so the remaining chain still verifies.
  The anchor is only recorded when the prune removed a *prefix* of
  the chain; pruning a backdated event appended late leaves the
  genesis intact and needs no anchor.
- The in-memory file DB also caps the audit log at 10,000 events;
  the same anchor mechanism covers truncation.

## SIEM export

Near-real-time export of chained events, in the spec §11 schema
(including `seq`, `prev_hash`, `hash`, so a downstream verifier can
re-check the chain):

| Sink | Env | Behaviour |
|---|---|---|
| File (JSONL) | `AIP_SIEM_FILE=/var/log/aip/siem.jsonl` | One JSON object per line, 0600. |
| Webhook | `AIP_SIEM_WEBHOOK_URL=https://siem.example/ingest` + `AIP_SIEM_WEBHOOK_TOKEN` | POSTs each event as JSON with a Bearer token; retries once on 5xx/network, never on 4xx. |

Both may be set. Export is **best-effort by design**: the local
hash chain is the authoritative record; a dead sink never blocks
the exchange, mint or gateway call that produced the event.
Failures are counted (`audit.CountingExporter`) and visible in the
server log; the events are not lost.

Recovery after a sink outage:

```
POST /v1/audit/export-now {"tenant_id":"…","limit":1000}   # Admin / SecOps
→ 200 {"exported": 42}
```

Event IDs are stable, so a SIEM that dedupes by event ID cannot
double-count a re-export. `POST /v1/audit/export-now` with no sink
configured answers 503.

## Audit sync and the chain

Events synced from a laptop instance (`POST /v1/audit/sync`) are
verified standalone on receipt: an event carrying a `hash` whose
recomputation does not match is **rejected** (counted in the
`rejected` field of the response) and never stored. Accepted events
are then **re-chained** into the receiving server's own per-tenant
chain (new `seq`/`prev_hash`/`hash`). The copy is a
transport-trusted replica; the source instance remains authoritative
for its own chain. See `docs/audit-sync.md`.

## What this is not (yet)

- **Not a WORM store.** The chain detects tampering; it does not
  prevent a host with write access from deleting the whole log.
  For WORM, export to a SIEM / object-lock store and verify there.
- **Not signed with a key.** The hash chain is tamper-*evident*,
  not a cryptographic signature: anyone who can rewrite the log
  can also recompute the chain — unless the SIEM copy (exported
  before the compromise) is compared. Key-based signing (HMAC /
  Ed25519 with a KMS key) is the v1.0 step; the chain fields are
  already in place for it.
- **No SSF/CAEP yet.** Revocation is still synchronous in-process;
  real-time revocation signals are v0.4d.
- **Multi-replica:** `PostgresStore` serialises chain appends
  within one process (`auditMu`). Deployments with several server
  replicas must serialise on the database (e.g.
  `pg_advisory_xact_lock` per tenant) — see the `PostgresStore`
  struct comment. A single replica cannot fork the chain.
