// SSF/CAEP signal receiver (v0.4d, spec §11).
//
// POST /v1/signals/receive accepts a signed Security Event Token
// (SET, RFC 8417) from another control plane, the IdP, or a peer
// server. Authentication is the SET's HMAC signature, not a session:
// a receiver with no shared secret configured refuses everything
// (fail closed). A verified event is applied idempotently through
// the broker (RevokeFromSignal — no re-transmission, so signals
// cannot echo) and the revocation cache, and its propagation latency
// (received - issued) is recorded.
//
// GET /v1/signals/latency reports the measured propagation latency
// (count / p50 / p95 / max / over-10s) against the 10s target.
// GET /v1/signals lists recent events (newest first).
package api

import (
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/signals"
	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
)

// ReceiveSignal handles POST /v1/signals/receive.
func (s *Server) ReceiveSignal(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST only")
		return
	}
	if len(s.SSFSecret) == 0 {
		writeErr(w, http.StatusUnauthorized, "signal_auth_not_configured", "no SSF shared secret configured (AIP_SSF_SECRET); refusing all signals")
		return
	}
	raw, err := io.ReadAll(r.Body)
	if err != nil || len(raw) == 0 {
		writeErr(w, http.StatusBadRequest, "bad_request", "empty SET body")
		return
	}
	ev, err := signals.VerifySET(string(raw), s.SSFSecret)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "signal_verification_failed", err.Error())
		return
	}
	receivedAt := time.Now()
	lat := receivedAt.Sub(ev.IssuedAt)
	if lat < 0 {
		lat = 0
	}
	ev.ReceivedAt = receivedAt
	if s.Signals != nil {
		s.Signals.RecordRemoteLatency(lat)
	}
	s.Obs.RecordRevocationLatency(r.Context(), ev.Type, lat)
	s.Obs.RecordSignalTransmitted(r.Context(), ev.Type, "received")
	// Apply idempotently: cache + broker (no re-transmit).
	if s.Signals != nil {
		if err := s.Signals.Apply(r.Context(), ev); err != nil {
			writeErr(w, http.StatusInternalServerError, "signal_apply_failed", err.Error())
			return
		}
	} else if s.Broker != nil {
		if _, err := s.Broker.RevokeFromSignal(ev.Subject.Kind, ev.Subject.ID, ev.Reason); err != nil {
			writeErr(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
	}
	s.DB.AuditAppend(&store.AuditEvent{ID: NewID("evt"), Timestamp: receivedAt, TenantID: ev.Subject.TenantID, Actor: "signal-receiver", Action: "signal_received", Decision: "allow", Detail: ev.Type + " " + ev.Subject.Kind + ":" + ev.Subject.ID + " latency_ms=" + strconv.FormatInt(lat.Milliseconds(), 10)})
	writeJSON(w, http.StatusAccepted, map[string]any{
		"accepted":    1,
		"event_type":  ev.Type,
		"subject":     ev.Subject.Kind + ":" + ev.Subject.ID,
		"latency_ms":  lat.Milliseconds(),
		"over_target": lat > signals.TargetLatency,
	})
}

// SignalLatency handles GET /v1/signals/latency.
func (s *Server) SignalLatency(w http.ResponseWriter, r *http.Request) {
	u := s.requireRole(w, r, store.RoleTenantAdmin, store.RoleSecOps, store.RoleAuditor)
	if u == nil {
		return
	}
	if s.Signals == nil {
		writeJSON(w, 200, map[string]any{"count": 0, "target_ns": int64(signals.TargetLatency), "note": "no signal hub configured"})
		return
	}
	st := s.Signals.Stats()
	writeJSON(w, 200, map[string]any{
		"count": st.Count, "last_ns": int64(st.Last), "p50_ns": int64(st.P50),
		"p95_ns": int64(st.P95), "max_ns": int64(st.Max),
		"over_target_10s": st.OverTarget, "target_ns": int64(st.Target),
	})
}

// ListSignals handles GET /v1/signals.
func (s *Server) ListSignals(w http.ResponseWriter, r *http.Request) {
	u := s.requireRole(w, r, store.RoleTenantAdmin, store.RoleSecOps, store.RoleAuditor)
	if u == nil {
		return
	}
	if s.Signals == nil {
		writeJSON(w, 200, []any{})
		return
	}
	evs := s.Signals.Recent()
	out := make([]map[string]any, 0, len(evs))
	for _, ev := range evs {
		out = append(out, map[string]any{
			"id": ev.ID, "type": ev.Type,
			"subject_kind": ev.Subject.Kind, "subject_id": ev.Subject.ID,
			"tenant_id": ev.Subject.TenantID, "reason": ev.Reason,
			"issued_at": ev.IssuedAt, "latency_ms": ev.Latency().Milliseconds(),
		})
	}
	writeJSON(w, 200, out)
}
