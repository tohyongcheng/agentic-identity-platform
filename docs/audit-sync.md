# Audit sync (v0.3)

Local (laptop) mode keeps its own audit log. Audit sync pushes those
events to the team server so a team's audit trail is complete even
when agents ran on a laptop. It is at-least-once, not exactly-once:
the receiver dedupes by event ID, so a retried batch cannot
double-count.

## Configuration

```sh
# On the laptop (sender):
AIP_TEAM_SERVER=https://aip.example.com
AIP_TEAM_SERVER_TOKEN=<sync token the team server accepts>

# On the team server (receiver):
AIP_SYNC_TOKEN=<same token>
# — or reuse the gateway key: X-AIP-Gateway-Key header is also accepted.
```

The syncer stores its watermark (the last event ID successfully
pushed) in `<AIP_DATA_DIR>/audit-sync.json` (0600). The watermark
advances only on an HTTP 200 from the team server. If the team
server is down, or returns a non-200, the sync fails, the error is
logged and recorded (`last_error`), and the pending events stay
queued for the next attempt. Nothing is lost on failure.

## How it runs

- In local mode the server pushes every 60s in the background
  (failures are logged, never fatal).
- `POST /v1/audit/sync-now` (Admin / SecOps) pushes immediately and
  returns `{accepted, pending}`.
- `GET /v1/audit/sync/status` returns `{configured, team_server,
  pending, last_synced_id, last_sync_at, last_error}`.

## Receiving endpoint

`POST /v1/audit/sync` (team server) accepts a batch:

```json
{"source": "laptop", "events": [{"id": "evt_…", "timestamp": "…", "tenant_id": "…", "actor": "…", "action": "exchange", "decision": "allow", "detail": "…"}]}
```

Auth: `Authorization: Bearer <AIP_SYNC_TOKEN>` or the gateway key
(`X-AIP-Gateway-Key`). Response: `{accepted, duplicates, rejected}`.
Events already present (same ID) count as duplicates and are not
stored again.

## Honest limits (v0.3, updated v0.4c)

- Events are hash-chained per tenant since v0.4c: the receiver
  verifies each incoming event's hash standalone and rejects
  tampered events (`rejected` in the response); accepted events are
  re-chained locally. The source instance remains authoritative for
  its own chain. See `docs/audit.md`.
- The receiver stores events as received; it does not verify the
  sender's tenant membership beyond the shared sync token. Use a
  per-tenant token when that matters.
- No backfill UI yet: pending counts and last error are in
  `/v1/audit/sync/status` and the server log.
