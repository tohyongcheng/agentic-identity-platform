# Audit + audit sync

## Sub-features

- `GET /v1/audit`: audit log, newest first, with tenant, actor,
  grant, tool, destination, decision.
- Audit sync (v0.3): local mode pushes queued events to the team
  server, watermarked, at-least-once, deduped by event ID
  (`POST /v1/audit/sync-now`, `GET /v1/audit/sync/status`).

## How to get to it (user POV)

A user asks "what did agents do on my behalf this week?" and
reads the audit log. A laptop-mode instance syncs its audit
events to the team server so the team log is complete.

## Driving it with scripts/verify.sh

After the exchange and gateway drives, `GET /v1/audit` must
contain `exchange` and `gateway_call` events. Audit sync is
driven as honest negatives in local mode with no team server:
`GET /v1/audit/sync/status` → 200 with `configured: false`;
`POST /v1/audit/sync-now` → 503. Proves it works: the audit
records the real drives, and the sync endpoints report their
real (unconfigured) state instead of pretending to sync.

## Gotchas

- The audit log is currently unsigned — no hash chain, no WORM,
  no SIEM export (v1.0). The harness proves events are
  recorded, not that they are tamper-evident. Do not claim more.
- A live sync (local → team server, dedupe on retry) is covered
  by the Go test suite (`TestAuditSync*`) and the v0.3 smoke
  test, not by this harness — it needs two servers. Add a
  two-server drive here when the map grows.
