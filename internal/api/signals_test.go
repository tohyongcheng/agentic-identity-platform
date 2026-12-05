package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/broker"
	"github.com/tohyongcheng/agentic-identity-platform/internal/signals"
)

const signalTestSecret = "api-signal-test-secret"

// wireSignals attaches a hub + cache + broker consumer to a test
// server, mirroring cmd/server/main.go.
func wireSignals(t *testing.T, srv *Server, secret string) *signals.RevocationCache {
	t.Helper()
	hub := &signals.Hub{}
	cache := signals.NewRevocationCache()
	hub.AddConsumer(cache)
	hub.AddConsumer(signals.FuncConsumer{ConsumerName: "broker", Fn: func(ctx context.Context, ev signals.Event) error {
		_, err := srv.Broker.RevokeFromSignal(ev.Subject.Kind, ev.Subject.ID, ev.Reason)
		return err
	}})
	srv.Signals = hub
	srv.SSFSecret = []byte(secret)
	srv.Broker.Signals = hub
	return cache
}

func TestReceiveSignalRevokesGrant(t *testing.T) {
	srv, db := testServer(t)
	cache := wireSignals(t, srv, signalTestSecret)
	_ = cache

	ev := signals.Event{
		ID: "sig_api1", Type: signals.EventTokenClaimsChange,
		Subject: signals.Subject{Kind: "grant", ID: "grt", TenantID: "tnt"},
		Reason:  "compromised", Actor: "peer-server",
		IssuedAt: time.Now().Add(-100 * time.Millisecond),
	}
	set, err := signals.SignSET(ev, []byte(signalTestSecret))
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	srv.Routes(mux)
	req := httptest.NewRequest(http.MethodPost, "/v1/signals/receive", strings.NewReader(set))
	req.Header.Set("Content-Type", "application/secevent+jwt")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("receive = %d, body %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "token-claims-change") {
		t.Fatalf("response missing event type: %s", rec.Body.String())
	}
	g, _ := db.Grant("grt")
	if !g.Revoked {
		t.Fatal("grant must be revoked by the inbound signal")
	}
	if !cache.Revoked("grant", "grt") {
		t.Fatal("revocation cache must record the inbound signal")
	}
	// Latency stats recorded a delivery under the 10s target.
	st := srv.Signals.Stats()
	if st.Count == 0 || st.OverTarget != 0 {
		t.Fatalf("latency stats = %+v", st)
	}
	// Exchange now denies the revoked grant.
	if _, err := srv.Broker.Exchange(broker.ExchangeRequest{AgentID: "agt", SessionID: "ses", GrantID: "grt", Audience: "api.github.com"}); err == nil {
		t.Fatal("exchange must deny a signal-revoked grant")
	}
}

func TestReceiveSignalRejects(t *testing.T) {
	srv, _ := testServer(t)
	wireSignals(t, srv, signalTestSecret)
	mux := http.NewServeMux()
	srv.Routes(mux)
	post := func(body string) int {
		req := httptest.NewRequest(http.MethodPost, "/v1/signals/receive", strings.NewReader(body))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec.Code
	}
	// Tampered SET.
	ev := signals.Event{ID: "sig_bad", Type: signals.EventSessionRevoked, Subject: signals.Subject{Kind: "session", ID: "ses"}, IssuedAt: time.Now()}
	set, _ := signals.SignSET(ev, []byte(signalTestSecret))
	if code := post(set[:len(set)-4] + "AAAA"); code != http.StatusUnauthorized {
		t.Fatalf("tampered SET = %d, want 401", code)
	}
	// Wrong secret.
	bad, _ := signals.SignSET(ev, []byte("wrong-secret"))
	if code := post(bad); code != http.StatusUnauthorized {
		t.Fatalf("wrong-secret SET = %d, want 401", code)
	}
	// Garbage.
	if code := post("garbage"); code != http.StatusUnauthorized {
		t.Fatalf("garbage SET = %d, want 401", code)
	}
	// No secret configured: receiver refuses everything.
	srv.SSFSecret = nil
	if code := post(set); code != http.StatusUnauthorized {
		t.Fatalf("no-secret receiver = %d, want 401", code)
	}
}

func TestSignalLatencyEndpoint(t *testing.T) {
	srv, _ := testServer(t)
	wireSignals(t, srv, signalTestSecret)
	mux := http.NewServeMux()
	srv.Routes(mux)
	admin := login(t, srv, "admin@acme.example")
	// Empty stats first.
	rec := doReq(t, srv, http.MethodGet, "/v1/signals/latency", nil, admin, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"count":0`) {
		t.Fatalf("latency endpoint = %d %s", rec.Code, rec.Body.String())
	}
	// One signal in, stats count > 0.
	ev := signals.Event{ID: "sig_lat2", Type: signals.EventSessionRevoked, Subject: signals.Subject{Kind: "session", ID: "ses"}, IssuedAt: time.Now().Add(-50 * time.Millisecond)}
	set, _ := signals.SignSET(ev, []byte(signalTestSecret))
	req := httptest.NewRequest(http.MethodPost, "/v1/signals/receive", strings.NewReader(set))
	mux.ServeHTTP(httptest.NewRecorder(), req)
	rec = doReq(t, srv, http.MethodGet, "/v1/signals/latency", nil, admin, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "target_ns") {
		t.Fatalf("latency endpoint after signal = %d %s", rec.Code, rec.Body.String())
	}
	// List endpoint shows the event.
	rec = doReq(t, srv, http.MethodGet, "/v1/signals", nil, admin, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "sig_lat2") {
		t.Fatalf("list signals = %d %s", rec.Code, rec.Body.String())
	}
	// A plain user may not read latency.
	user := login(t, srv, "user1@acme.example")
	rec = doReq(t, srv, http.MethodGet, "/v1/signals/latency", nil, user, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("user latency read = %d, want 403", rec.Code)
	}
}
