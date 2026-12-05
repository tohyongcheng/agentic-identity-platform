package api

import (
	"encoding/json"
	"net/http"

	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
)

// ReceiveAuditSync accepts a batch of audit events from a local
// (laptop) instance. Auth: the sync bearer token (AIP_SYNC_TOKEN)
// or the gateway key. Events are deduped by ID — a retried batch
// cannot double-count — and appended as stored. The response reports
// accepted vs duplicates so the sender can advance its watermark.
//
// v0.4c: an incoming event that carries a hash is verified
// standalone (its hash must recompute from its own fields) before
// it is accepted; a tampered event is rejected and counted, never
// stored. Accepted events are then re-chained into this server's
// own per-tenant chain (new Seq/PrevHash/Hash) — the copy is a
// transport-trusted replica, and the source instance remains
// authoritative for its own chain.
func (s *Server) ReceiveAuditSync(w http.ResponseWriter, r *http.Request) {
	if s.SyncToken == "" && s.GatewayKey == "" {
		writeErr(w, 503, "sync_not_configured", "audit sync not configured (set AIP_SYNC_TOKEN)")
		return
	}
	ok := false
	if s.SyncToken != "" && r.Header.Get("Authorization") == "Bearer "+s.SyncToken {
		ok = true
	}
	if s.GatewayKey != "" && r.Header.Get("X-AIP-Gateway-Key") == s.GatewayKey {
		ok = true
	}
	if !ok {
		writeErr(w, 401, "unauthenticated", "sync token or gateway key required")
		return
	}
	var body struct {
		Source string              `json:"source"`
		Events []*store.AuditEvent `json:"events"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "bad_request", "invalid JSON body")
		return
	}
	existing := map[string]bool{}
	for _, e := range s.DB.AuditList("", 10000) {
		existing[e.ID] = true
	}
	accepted, duplicates, rejected := 0, 0, 0
	for _, e := range body.Events {
		if e == nil || e.ID == "" {
			continue
		}
		if existing[e.ID] {
			duplicates++
			continue
		}
		if e.Hash != "" && store.ComputeAuditHash(e) != e.Hash {
			rejected++
			continue
		}
		s.DB.AuditAppend(e)
		existing[e.ID] = true
		accepted++
	}
	writeJSON(w, 200, map[string]any{"accepted": accepted, "duplicates": duplicates, "rejected": rejected})
}

// SyncAuditNow triggers an audit sync push from this instance to its
// configured team server (local mode). Admin / SecOps only.
func (s *Server) SyncAuditNow(w http.ResponseWriter, r *http.Request) {
	u := s.requireRole(w, r, store.RoleTenantAdmin, store.RoleSecOps)
	if u == nil {
		return
	}
	if s.AuditSync == nil {
		writeErr(w, 503, "sync_not_configured", "no team server configured (set AIP_TEAM_SERVER)")
		return
	}
	n, err := s.AuditSync.Sync(r.Context())
	if err != nil {
		writeErr(w, 502, "sync_failed", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"accepted": n, "pending": s.AuditSync.Pending()})
}

// AuditSyncStatus reports the local audit-sync state.
func (s *Server) AuditSyncStatus(w http.ResponseWriter, r *http.Request) {
	if s.requireAuth(w, r) == nil {
		return
	}
	if s.AuditSync == nil {
		writeJSON(w, 200, map[string]any{"configured": false, "pending": 0})
		return
	}
	writeJSON(w, 200, s.AuditSync.Status())
}
