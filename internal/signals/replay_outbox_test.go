package signals

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// Replay (v1.1): Apply is a no-op for a jti already applied — a
// redelivered signal never re-applies, even across hub restarts
// when the store is persistent.
func TestHubApplyDedupesReplay(t *testing.T) {
	h := &Hub{}
	calls := 0
	h.AddConsumer(FuncConsumer{ConsumerName: "count", Fn: func(ctx context.Context, ev Event) error {
		calls++
		return nil
	}})
	ev := Event{ID: "sig_replay", Type: EventSessionRevoked,
		Subject: Subject{Kind: "session", ID: "ses_1"}, IssuedAt: time.Now()}
	if err := h.Apply(context.Background(), ev); err != nil {
		t.Fatal(err)
	}
	if err := h.Apply(context.Background(), ev); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("redelivered signal applied %d times, want 1", calls)
	}
	// A fresh hub over the same persistent store also refuses it.
	h2 := &Hub{Replay: h.Replay}
	h2.AddConsumer(FuncConsumer{ConsumerName: "count", Fn: func(ctx context.Context, ev Event) error {
		calls++
		return nil
	}})
	if err := h2.Apply(context.Background(), ev); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("second hub applied a replayed signal: %d calls", calls)
	}
}

// Outbox (v1.1): a failed transmission is queued and retried by
// FlushOutbox; a success deletes it.
func TestHubOutboxRetry(t *testing.T) {
	failures := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		failures++
		if failures < 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	h := &Hub{}
	h.AddTransmitter(&HTTPTransmitter{URL: srv.URL, Secret: []byte(testSecret)})
	ev := Event{ID: "sig_retry", Type: EventSessionRevoked,
		Subject: Subject{Kind: "session", ID: "ses_1"}, IssuedAt: time.Now()}
	if err := h.Transmit(context.Background(), ev); err == nil {
		t.Fatal("Transmit to a failing receiver must error")
	}
	pending, err := h.outbox().Pending(10)
	if err != nil || len(pending) != 1 {
		t.Fatalf("failed transmission was not queued: %d %v", len(pending), err)
	}
	// The retry lands (server recovers on the second request) and
	// the entry is deleted.
	if err := h.FlushOutbox(context.Background()); err != nil {
		t.Fatalf("FlushOutbox: %v", err)
	}
	if pending, _ := h.outbox().Pending(10); len(pending) != 0 {
		t.Fatalf("delivered entry still queued: %d", len(pending))
	}
}

// Outbox dead-letter: after MaxOutboxAttempts the entry is
// dropped. The backoff means FlushOutbox will not retry an entry
// before it is due, so the attempt budget is driven at the store
// level here (the backoff schedule itself is covered by
// TestMemoryOutboxBackoff), and the hub's dead-letter accounting
// is covered by TestHubFlushOutboxCountsDeadLetter below.
func TestHubOutboxDeadLetters(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	h := &Hub{}
	h.AddTransmitter(&HTTPTransmitter{URL: srv.URL, Secret: []byte(testSecret)})
	ev := Event{ID: "sig_dead", Type: EventSessionRevoked,
		Subject: Subject{Kind: "session", ID: "ses_1"}, IssuedAt: time.Now()}
	_ = h.Transmit(context.Background(), ev)
	if pending, _ := h.outbox().Pending(10); len(pending) != 1 {
		t.Fatalf("failed transmission was not queued: %d", len(pending))
	}
	for i := 0; i < MaxOutboxAttempts-1; i++ {
		if dead, err := h.outbox().Fail("sig_dead"); err != nil || dead {
			t.Fatalf("Fail %d: dead=%v err=%v", i, dead, err)
		}
	}
	if dead, err := h.outbox().Fail("sig_dead"); err != nil || !dead {
		t.Fatalf("final Fail: dead=%v err=%v", dead, err)
	}
	if pending, _ := h.outbox().Pending(10); len(pending) != 0 {
		t.Fatalf("dead-lettered entry still queued: %d", len(pending))
	}
}

// stubOutbox is a controllable OutboxStore for hub accounting tests.
type stubOutbox struct {
	events   []Event
	failDead bool
	deleted  []string
}

func (s *stubOutbox) Enqueue(ev Event) error { s.events = append(s.events, ev); return nil }
func (s *stubOutbox) Pending(limit int) ([]Event, error) {
	return append([]Event(nil), s.events...), nil
}
func (s *stubOutbox) Delete(id string) error {
	s.deleted = append(s.deleted, id)
	for i, ev := range s.events {
		if ev.ID == id {
			s.events = append(s.events[:i], s.events[i+1:]...)
		}
	}
	return nil
}
func (s *stubOutbox) Fail(id string) (bool, error) { return s.failDead, nil }

// TestHubFlushOutboxCountsDeadLetter: when the outbox reports an
// entry dead, the hub counts it.
func TestHubFlushOutboxCountsDeadLetter(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	h := &Hub{Outbox: &stubOutbox{failDead: true}}
	h.AddTransmitter(&HTTPTransmitter{URL: srv.URL, Secret: []byte(testSecret)})
	ev := Event{ID: "sig_dl", Type: EventSessionRevoked,
		Subject: Subject{Kind: "session", ID: "ses_1"}, IssuedAt: time.Now()}
	if err := h.FlushOutbox(context.Background()); err != nil {
		t.Fatalf("flush on empty outbox: %v", err)
	}
	_ = h.outbox().Enqueue(ev)
	if err := h.FlushOutbox(context.Background()); err != nil {
		t.Fatalf("FlushOutbox: %v", err)
	}
	if h.DeadLettered() != 1 {
		t.Fatalf("dead-lettered = %d, want 1", h.DeadLettered())
	}
}

func TestMemoryOutboxBackoff(t *testing.T) {
	o := newMemoryOutbox()
	ev := Event{ID: "sig_bo", Type: EventSessionRevoked,
		Subject: Subject{Kind: "session", ID: "ses_1"}, IssuedAt: time.Now()}
	if err := o.Enqueue(ev); err != nil {
		t.Fatal(err)
	}
	// Enqueue is first-writer-wins.
	if err := o.Enqueue(ev); err != nil {
		t.Fatal(err)
	}
	if pending, _ := o.Pending(10); len(pending) != 1 {
		t.Fatalf("duplicate enqueue: %d pending", len(pending))
	}
	// After a failure the entry is not due until its backoff elapses.
	if dead, err := o.Fail("sig_bo"); err != nil || dead {
		t.Fatalf("first Fail: dead=%v err=%v", dead, err)
	}
	if pending, _ := o.Pending(10); len(pending) != 0 {
		t.Fatal("failed entry is due before its backoff elapsed")
	}
	// Fail on an unknown id is a no-op, not an error.
	if dead, err := o.Fail("nope"); err != nil || dead {
		t.Fatalf("Fail unknown: dead=%v err=%v", dead, err)
	}
}
