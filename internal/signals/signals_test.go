package signals

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const testSecret = "test-ssf-secret-not-for-production"

func TestEventTypeForKind(t *testing.T) {
	cases := map[string]string{
		"grant":   EventTokenClaimsChange,
		"agent":   EventTokenClaimsChange,
		"session": EventSessionRevoked,
		"user":    EventCredentialChange,
	}
	for kind, want := range cases {
		if got := EventTypeForKind(kind); got != want {
			t.Fatalf("EventTypeForKind(%q) = %q, want %q", kind, got, want)
		}
	}
}

func TestSignVerifySETRoundTrip(t *testing.T) {
	ev := Event{
		ID: "sig_test1", Type: EventSessionRevoked,
		Subject: Subject{Kind: "session", ID: "ses_1", TenantID: "tnt"},
		Reason:  "test", Actor: "control-plane",
		IssuedAt: time.Now().UTC().Truncate(time.Second),
	}
	set, err := SignSET(ev, []byte(testSecret))
	if err != nil {
		t.Fatal(err)
	}
	got, err := VerifySET(set, []byte(testSecret))
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != ev.ID || got.Type != ev.Type || got.Subject.ID != "ses_1" || got.Subject.Kind != "session" || got.Subject.TenantID != "tnt" || got.Reason != "test" {
		t.Fatalf("round trip mismatch: %+v", got)
	}
	if !got.IssuedAt.Equal(ev.IssuedAt) {
		t.Fatalf("iat mismatch: %v vs %v", got.IssuedAt, ev.IssuedAt)
	}
}

func TestVerifySETRejects(t *testing.T) {
	ev := Event{ID: "sig_x", Type: EventTokenClaimsChange, Subject: Subject{Kind: "grant", ID: "grt"}, IssuedAt: time.Now()}
	set, err := SignSET(ev, []byte(testSecret))
	if err != nil {
		t.Fatal(err)
	}
	// Wrong secret.
	if _, err := VerifySET(set, []byte("wrong-secret")); err == nil {
		t.Fatal("wrong secret must fail verification")
	}
	// Tampered payload (flip a byte in the middle part).
	parts := strings.Split(set, ".")
	tampered := parts[0] + "." + parts[1][:len(parts[1])-2] + "AA" + "." + parts[2]
	if _, err := VerifySET(tampered, []byte(testSecret)); err == nil {
		t.Fatal("tampered SET must fail verification")
	}
	// Malformed.
	if _, err := VerifySET("not-a-set", []byte(testSecret)); err == nil {
		t.Fatal("malformed SET must fail verification")
	}
	// Future iat.
	future := ev
	future.ID = "sig_future"
	future.IssuedAt = time.Now().Add(10 * time.Minute)
	fset, err := SignSET(future, []byte(testSecret))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifySET(fset, []byte(testSecret)); err == nil {
		t.Fatal("SET with iat 10 minutes in the future must fail verification")
	}
	// No secret at all.
	if _, err := SignSET(ev, nil); err == nil {
		t.Fatal("signing without a secret must fail")
	}
	if _, err := VerifySET(set, nil); err == nil {
		t.Fatal("verifying without a secret must fail")
	}
}

func TestHubTransmitFanoutAndLatency(t *testing.T) {
	hub := &Hub{}
	cache := NewRevocationCache()
	hub.AddConsumer(cache)
	seen := 0
	hub.AddConsumer(FuncConsumer{ConsumerName: "counter", Fn: func(_ context.Context, ev Event) error {
		seen++
		return nil
	}})

	// Issue 250ms ago so latency is measurable and non-trivial.
	ev := Event{
		ID: "sig_lat", Type: EventSessionRevoked,
		Subject: Subject{Kind: "session", ID: "ses_9", TenantID: "tnt"},
		Reason:  "test", IssuedAt: time.Now().Add(-250 * time.Millisecond),
	}
	if err := hub.Transmit(context.Background(), ev); err != nil {
		t.Fatal(err)
	}
	if seen != 1 {
		t.Fatalf("consumer saw %d events, want 1", seen)
	}
	if !cache.Revoked("session", "ses_9") {
		t.Fatal("revocation cache must record the signalled session")
	}
	if at, ok := cache.RevokedAt("session", "ses_9"); !ok || at.IsZero() {
		t.Fatal("RevokedAt must return the revocation time")
	}
	st := hub.Stats()
	if st.Count == 0 {
		t.Fatal("latency stats must record deliveries")
	}
	// Two consumers => two latency samples, each ~250ms.
	if st.Count != 2 {
		t.Fatalf("latency count = %d, want 2 (one per consumer)", st.Count)
	}
	if st.P50 < 200*time.Millisecond || st.P50 > 2*time.Second {
		t.Fatalf("p50 latency = %v, want ~250ms", st.P50)
	}
	if st.Max < st.P50 {
		t.Fatalf("max %v < p50 %v", st.Max, st.P50)
	}
	if st.OverTarget != 0 {
		t.Fatalf("over-target count = %d, want 0", st.OverTarget)
	}
	if len(hub.Recent()) != 1 || hub.Recent()[0].ID != "sig_lat" {
		t.Fatalf("Recent() = %+v", hub.Recent())
	}
}

func TestHubApplyDoesNotTransmit(t *testing.T) {
	// An inbound Apply must reach local consumers but never POST
	// to HTTP transmitters (no echo).
	posts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		posts++
		w.WriteHeader(200)
	}))
	defer srv.Close()
	hub := &Hub{}
	cache := NewRevocationCache()
	hub.AddConsumer(cache)
	hub.AddTransmitter(&HTTPTransmitter{URL: srv.URL, Secret: []byte(testSecret)})
	ev := Event{ID: "sig_in", Type: EventTokenClaimsChange, Subject: Subject{Kind: "grant", ID: "grt"}, IssuedAt: time.Now()}
	if err := hub.Apply(context.Background(), ev); err != nil {
		t.Fatal(err)
	}
	if posts != 0 {
		t.Fatalf("Apply must not POST to transmitters, got %d posts", posts)
	}
	if !cache.Revoked("grant", "grt") {
		t.Fatal("Apply must reach local consumers")
	}
	// Transmit DOES post.
	if err := hub.Transmit(context.Background(), ev); err != nil {
		t.Fatal(err)
	}
	if posts != 1 {
		t.Fatalf("Transmit must POST once, got %d", posts)
	}
}

func TestHTTPTransmitterVerifiesSET(t *testing.T) {
	var gotSET string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, r.ContentLength)
		_, _ = r.Body.Read(b)
		gotSET = string(b)
		if r.Header.Get("Content-Type") != "application/secevent+jwt" {
			t.Errorf("content-type = %q", r.Header.Get("Content-Type"))
		}
		w.WriteHeader(202)
	}))
	defer srv.Close()
	tx := &HTTPTransmitter{URL: srv.URL, Secret: []byte(testSecret)}
	ev := Event{ID: "sig_http", Type: EventCredentialChange, Subject: Subject{Kind: "user", ID: "usr_1"}, IssuedAt: time.Now()}
	lat, err := tx.Transmit(context.Background(), ev)
	if err != nil {
		t.Fatal(err)
	}
	if lat < 0 {
		t.Fatalf("latency = %v, want >= 0", lat)
	}
	if _, err := VerifySET(gotSET, []byte(testSecret)); err != nil {
		t.Fatalf("transmitted SET does not verify: %v", err)
	}
	// Non-2xx is an error.
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
	}))
	defer bad.Close()
	tx2 := &HTTPTransmitter{URL: bad.URL, Secret: []byte(testSecret)}
	if _, err := tx2.Transmit(context.Background(), ev); err == nil {
		t.Fatal("500 from receiver must be an error")
	}
}

func TestLatencyStatsPercentiles(t *testing.T) {
	r := &latencyRecorder{}
	for _, d := range []time.Duration{10 * time.Millisecond, 20 * time.Millisecond, 30 * time.Millisecond, 40 * time.Millisecond, 15 * time.Second} {
		r.record(d)
	}
	st := r.stats()
	if st.Count != 5 || st.P50 != 30*time.Millisecond || st.Max != 15*time.Second {
		t.Fatalf("stats = %+v", st)
	}
	if st.OverTarget != 1 {
		t.Fatalf("over-target = %d, want 1", st.OverTarget)
	}
	if st.Target != TargetLatency {
		t.Fatalf("target = %v", st.Target)
	}
}

func TestRevocationCache(t *testing.T) {
	c := NewRevocationCache()
	if c.Revoked("grant", "g1") {
		t.Fatal("empty cache must not report revocations")
	}
	if err := c.Consume(context.Background(), Event{ID: "s1", Type: EventTokenClaimsChange, Subject: Subject{Kind: "grant", ID: "g1"}, IssuedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if !c.Revoked("grant", "g1") || c.Revoked("grant", "g2") || c.Revoked("session", "g1") {
		t.Fatal("cache lookup mismatch")
	}
}
