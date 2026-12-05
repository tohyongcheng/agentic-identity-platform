// IdP CAEP receiver (v1.2, spec §11).
//
// POST /v1/signals/idp/{provider} accepts a signed Security Event
// Token (SET, RFC 8417) pushed by an identity provider acting as an
// SSF transmitter — Entra, Okta or Google. Authentication is the
// SET's RS256 signature against the IdP's JWKS (internal/idpcaep),
// not a session: a provider with no profile configured refuses
// everything (fail closed). A verified event is applied
// idempotently through the broker (RevokeFromSignal — no
// re-transmission, so signals cannot echo) and its propagation
// latency (received - issued) is recorded, like the control-plane
// receiver in signals.go.
//
// An event for a subject the platform does not know is accepted
// (202) but not applied, and audited as such — the transmitter
// retrying it would not help.
package api

import (
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/idpcaep"
	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
)

// ReceiveIdPSignal handles POST /v1/signals/idp/{provider}.
func (s *Server) ReceiveIdPSignal(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST only")
		return
	}
	provider := strings.TrimPrefix(r.URL.Path, "/v1/signals/idp/")
	provider = strings.Trim(provider, "/")
	verifier, ok := s.IdPCAEP[provider]
	if !ok || verifier == nil {
		writeErr(w, http.StatusUnauthorized, "idp_caep_not_configured", "no CAEP profile configured for IdP "+provider+" (see docs/revocation.md); refusing all signals")
		return
	}
	raw, err := io.ReadAll(r.Body)
	if err != nil || len(raw) == 0 {
		writeErr(w, http.StatusBadRequest, "bad_request", "empty SET body")
		return
	}
	ev, err := verifier.VerifySET(string(raw))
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
	// Resolve the IdP subject to a local user. Session events name
	// a session directly and need no user lookup.
	kind := ev.Kind()
	subject := ev.Subject()
	applied := false
	note := ""
	if kind == "session" {
		subject = ev.SessionID
	} else if u := s.findUserByIdPSubject(ev); u != nil {
		subject = u.ID
	} else {
		note = "unknown subject " + ev.SubjectID + " (no local user with that IdP subject or email)"
	}
	if note == "" && s.Broker != nil {
		if _, err := s.Broker.RevokeFromSignal(kind, subject, "idp-caep:"+provider+":"+ev.Type); err != nil {
			writeErr(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		applied = true
	}
	decision := "allow"
	if !applied {
		decision = "deny"
	}
	detail := ev.Type + " " + kind + ":" + subject + " latency_ms=" + strconv.FormatInt(lat.Milliseconds(), 10)
	if note != "" {
		detail += " (" + note + ")"
	}
	s.DB.AuditAppend(&store.AuditEvent{ID: NewID("evt"), Timestamp: receivedAt, TenantID: "", Actor: "idp-caep:" + provider, Action: "signal_received", Decision: decision, Detail: detail})
	writeJSON(w, http.StatusAccepted, map[string]any{
		"accepted":    1,
		"applied":     applied,
		"event_type":  ev.Type,
		"subject":     kind + ":" + subject,
		"latency_ms":  lat.Milliseconds(),
		"over_target": lat > 10*time.Second,
		"note":        note,
	})
}

// findUserByIdPSubject resolves an IdP subject to a local user: by
// OIDC subject first, then by email. It searches all tenants — the
// SET carries no tenant id, and the IdP subject is globally unique
// per issuer.
func (s *Server) findUserByIdPSubject(ev idpcaep.Event) *store.User {
	if ev.SubjectID != "" {
		for _, u := range s.DB.ListUsers("") {
			if u.Subject == ev.SubjectID && u.Subject != "" {
				return u
			}
		}
	}
	email := ev.Email
	if email == "" {
		email = ev.SubjectID
	}
	if email != "" {
		for _, u := range s.DB.ListUsers("") {
			if strings.EqualFold(u.Email, email) {
				return u
			}
		}
	}
	return nil
}
