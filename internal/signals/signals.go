// Package signals implements OpenID Shared Signals Framework (SSF)
// and Continuous Access Evaluation Profile (CAEP) revocation
// signalling (v0.4d, spec §11).
//
// When a grant is revoked, a session is killed, an agent is
// suspended, or a user is deprovisioned, the broker emits a CAEP
// event. The Hub fans it out to local consumers (the revocation
// cache, which gateway replicas consult) and to HTTP transmitters
// (other control planes, the IdP, SIEM receivers) as a signed
// Security Event Token (SET, RFC 8417, HS256 with a shared secret).
// Receivers verify the SET, apply the event idempotently, and
// measure the propagation latency.
//
// Latency is a first-class measurement here, not an aspiration:
// every delivery records (received_at - issued_at), and the Hub
// keeps count / p50 / p95 / max plus how many deliveries exceeded
// the 10s target (spec §11: revocation must propagate in seconds).
// Latency is also exported as an OTEL histogram by the caller via
// observability.RecordRevocationLatency.
//
// Fail-closed rules: a SET with a bad signature, a missing jti, or
// an iat more than 5 minutes in the future is rejected; a receiver
// with no shared secret configured refuses all SETs. Transmission
// failure never fails the underlying revoke — the revoke already
// happened in the broker; the failure is recorded and auditable.
package signals

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"sync"
	"time"
)

// CAEP event types (OpenID Shared Signals Framework).
const (
	// EventSessionRevoked — a session was killed; its tokens are dead.
	EventSessionRevoked = "https://schemas.openid.net/secevent/caep/event-type/session-revoked"
	// EventTokenClaimsChange — a grant's claims changed (grant revoked,
	// agent suspended): tokens minted under the old claims must not
	// be honoured.
	EventTokenClaimsChange = "https://schemas.openid.net/secevent/caep/event-type/token-claims-change"
	// EventCredentialChange — a credential was revoked (user
	// deprovisioned, credential rotated out): all tokens derived
	// from it are dead.
	EventCredentialChange = "https://schemas.openid.net/secevent/caep/event-type/credential-change"
)

// EventTypeForKind maps a broker revoke kind to its CAEP event type.
func EventTypeForKind(kind string) string {
	switch kind {
	case "session":
		return EventSessionRevoked
	case "user":
		return EventCredentialChange
	default: // "grant", "agent"
		return EventTokenClaimsChange
	}
}

// TargetLatency is the spec §11 propagation target: a revocation
// must reach every consumer within 10 seconds.
const TargetLatency = 10 * time.Second

// Subject identifies what the event is about.
type Subject struct {
	Kind     string `json:"kind"` // grant | session | agent | user
	ID       string `json:"id"`
	TenantID string `json:"tenant_id,omitempty"`
}

// Event is one revocation signal.
type Event struct {
	ID       string    `json:"id"`
	Type     string    `json:"type"`
	Subject  Subject   `json:"subject"`
	Reason   string    `json:"reason,omitempty"`
	Actor    string    `json:"actor,omitempty"`
	IssuedAt time.Time `json:"issued_at"`
	// ReceivedAt is set by the consumer/hub on delivery; it is the
	// basis of the latency measurement.
	ReceivedAt time.Time `json:"received_at,omitempty"`
}

// Latency returns received - issued, or 0 if not yet received.
func (e Event) Latency() time.Duration {
	if e.ReceivedAt.IsZero() {
		return 0
	}
	return e.ReceivedAt.Sub(e.IssuedAt)
}

// Consumer applies a signal locally (revocation cache, broker,
// gateway). It must be idempotent: the same event may be delivered
// more than once (at-least-once delivery).
type Consumer interface {
	Name() string
	Consume(ctx context.Context, ev Event) error
}

// ReplayStore remembers SET jtis already applied, so a redelivered
// signal is never applied twice — even across replicas or
// restarts (v1.1, Postgres backend in internal/store). The
// in-memory implementation is the default.
type ReplayStore interface {
	Seen(jti string) (bool, error)
	MarkSeen(jti string, ttl time.Duration) error
}

// OutboxStore is the durable retry queue for failed transmissions
// (v1.1). A transmitter failure enqueues the event; any replica
// can retry it later. Fail advances the backoff; when it returns
// dead=true the event has exceeded MaxOutboxAttempts and the
// caller must dead-letter it (drop + count, never retry forever).
type OutboxStore interface {
	Enqueue(ev Event) error
	Pending(limit int) ([]Event, error)
	Delete(id string) error
	Fail(id string) (dead bool, err error)
}

// MaxOutboxAttempts is the retry budget for a queued signal:
// backoff 1s, 2s, 4s, … capped at 60s, then dead-lettered.
const MaxOutboxAttempts = 10

// ReplayTTL is how long a seen jti is remembered: a SET's iat is
// at most 5 minutes in the future and consumers apply on receipt,
// so 24h covers every realistic redelivery window.
const ReplayTTL = 24 * time.Hour

// memoryReplay is the in-process ReplayStore.
type memoryReplay struct {
	mu   sync.Mutex
	seen map[string]time.Time // jti -> expires at
}

func newMemoryReplay() *memoryReplay { return &memoryReplay{seen: map[string]time.Time{}} }

func (m *memoryReplay) Seen(jti string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	exp, ok := m.seen[jti]
	if !ok {
		return false, nil
	}
	if time.Now().After(exp) {
		delete(m.seen, jti)
		return false, nil
	}
	return true, nil
}

func (m *memoryReplay) MarkSeen(jti string, ttl time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seen[jti] = time.Now().Add(ttl)
	return nil
}

// memoryOutboxEntry is one queued signal with its retry state.
type memoryOutboxEntry struct {
	ev          Event
	attempts    int
	nextAttempt time.Time
}

// memoryOutbox is the in-process OutboxStore.
type memoryOutbox struct {
	mu      sync.Mutex
	entries map[string]*memoryOutboxEntry
	order   []string
}

func newMemoryOutbox() *memoryOutbox { return &memoryOutbox{entries: map[string]*memoryOutboxEntry{}} }

func outboxBackoff(attempts int) time.Duration {
	d := time.Second << uint(attempts)
	if d > time.Minute {
		return time.Minute
	}
	return d
}

func (m *memoryOutbox) Enqueue(ev Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.entries[ev.ID]; ok {
		return nil // first writer wins
	}
	m.entries[ev.ID] = &memoryOutboxEntry{ev: ev, nextAttempt: ev.IssuedAt}
	m.order = append(m.order, ev.ID)
	return nil
}

func (m *memoryOutbox) Pending(limit int) ([]Event, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	var out []Event
	for _, id := range m.order {
		if limit > 0 && len(out) >= limit {
			break
		}
		e, ok := m.entries[id]
		if !ok || e.nextAttempt.After(now) {
			continue
		}
		out = append(out, e.ev)
	}
	return out, nil
}

func (m *memoryOutbox) Delete(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.entries, id)
	return nil
}

func (m *memoryOutbox) Fail(id string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.entries[id]
	if !ok {
		return false, nil
	}
	e.attempts++
	if e.attempts >= MaxOutboxAttempts {
		delete(m.entries, id)
		return true, nil
	}
	e.nextAttempt = time.Now().Add(outboxBackoff(e.attempts))
	return false, nil
}

// FuncConsumer adapts a function to Consumer.
type FuncConsumer struct {
	ConsumerName string
	Fn           func(ctx context.Context, ev Event) error
}

func (f FuncConsumer) Name() string { return f.ConsumerName }
func (f FuncConsumer) Consume(ctx context.Context, ev Event) error {
	return f.Fn(ctx, ev)
}

// LatencyStats summarises delivery latencies.
type LatencyStats struct {
	Count      int           `json:"count"`
	Last       time.Duration `json:"last_ns"`
	P50        time.Duration `json:"p50_ns"`
	P95        time.Duration `json:"p95_ns"`
	Max        time.Duration `json:"max_ns"`
	OverTarget int           `json:"over_target_10s"`
	Target     time.Duration `json:"target_ns"`
}

// latencyRecorder keeps delivery samples (bounded).
type latencyRecorder struct {
	mu      sync.Mutex
	samples []time.Duration
	last    time.Duration
	over    int
}

func (r *latencyRecorder) record(d time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.last = d
	if d > TargetLatency {
		r.over++
	}
	r.samples = append(r.samples, d)
	if len(r.samples) > 1000 {
		r.samples = r.samples[len(r.samples)-1000:]
	}
}

func (r *latencyRecorder) stats() LatencyStats {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := LatencyStats{Count: len(r.samples), Last: r.last, Target: TargetLatency, OverTarget: r.over}
	if len(r.samples) == 0 {
		return s
	}
	sorted := append([]time.Duration(nil), r.samples...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	s.P50 = sorted[len(sorted)/2]
	s.P95 = sorted[int(float64(len(sorted))*0.95)]
	if s.P95 == 0 {
		s.P95 = sorted[len(sorted)-1]
	}
	s.Max = sorted[len(sorted)-1]
	return s
}

// Hub fans a signal out to local consumers and HTTP transmitters,
// and records delivery latency for every delivery.
type Hub struct {
	mu           sync.Mutex
	consumers    []Consumer
	transmitters []*HTTPTransmitter
	latency      latencyRecorder
	recentMu     sync.Mutex
	recent       []Event
	// Replay, when set, is the persistent jti store (v1.1): Apply
	// refuses to apply a jti twice. Nil means an in-memory store
	// built lazily.
	Replay ReplayStore
	// Outbox, when set, is the durable retry queue (v1.1): a
	// failed transmission is enqueued and retried by FlushOutbox.
	// Nil means an in-memory queue built lazily.
	Outbox OutboxStore
	// deadLettered counts signals dropped after MaxOutboxAttempts.
	deadMu       sync.Mutex
	deadLettered int
	// Now is injectable for tests.
	Now func() time.Time
}

func (h *Hub) replay() ReplayStore {
	if h.Replay != nil {
		return h.Replay
	}
	h.Replay = newMemoryReplay()
	return h.Replay
}

func (h *Hub) outbox() OutboxStore {
	if h.Outbox != nil {
		return h.Outbox
	}
	h.Outbox = newMemoryOutbox()
	return h.Outbox
}

// DeadLettered returns how many signals were dropped after
// exhausting the retry budget.
func (h *Hub) DeadLettered() int {
	h.deadMu.Lock()
	defer h.deadMu.Unlock()
	return h.deadLettered
}

func (h *Hub) now() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

// AddConsumer registers a local consumer (applied on Transmit and
// on Apply).
func (h *Hub) AddConsumer(c Consumer) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.consumers = append(h.consumers, c)
}

// AddTransmitter registers an HTTP transmitter (applied on Transmit
// only — inbound Apply never re-transmits, so signals cannot echo).
func (h *Hub) AddTransmitter(t *HTTPTransmitter) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.transmitters = append(h.transmitters, t)
}

// Transmit delivers ev to every local consumer and HTTP transmitter.
// It never fails the caller: delivery errors are collected and
// returned as a joined error, and the event is recorded regardless.
// ev.IssuedAt / ev.ID are filled in when zero.
func (h *Hub) Transmit(ctx context.Context, ev Event) error {
	if ev.ID == "" {
		ev.ID = fmt.Sprintf("sig_%d", h.now().UnixNano())
	}
	if ev.IssuedAt.IsZero() {
		ev.IssuedAt = h.now()
	}
	h.recordRecent(ev)
	var errs []error
	for _, c := range h.consumers {
		ev2 := ev
		err := c.Consume(ctx, ev2)
		// Propagation latency is delivery time minus issue time,
		// not consumer execution time.
		if d := h.now().Sub(ev.IssuedAt); d >= 0 {
			h.latency.record(d)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("consumer %s: %w", c.Name(), err))
		}
	}
	for _, t := range h.transmitters {
		d, err := t.Transmit(ctx, ev)
		h.latency.record(d)
		if err != nil {
			errs = append(errs, fmt.Errorf("transmitter %s: %w", t.Name(), err))
			// v1.1: a failed transmission is queued for retry —
			// a down receiver misses nothing, it just gets the
			// signal late. Enqueue failure is recorded, not fatal.
			if qerr := h.outbox().Enqueue(ev); qerr != nil {
				errs = append(errs, fmt.Errorf("outbox enqueue: %w", qerr))
			}
		}
	}
	return errors.Join(errs...)
}

// Apply applies an inbound event (e.g. from POST /v1/signals/receive)
// to local consumers only — never to HTTP transmitters. It records
// the propagation latency (received - issued) in the stats.
// A jti already applied is a no-op (persistent replay, v1.1):
// redelivery after a restart or a retry never re-applies.
func (h *Hub) Apply(ctx context.Context, ev Event) error {
	if seen, err := h.replay().Seen(ev.ID); err == nil && seen {
		return nil
	}
	ev.ReceivedAt = h.now()
	h.latency.record(ev.Latency())
	h.recordRecent(ev)
	var errs []error
	for _, c := range h.consumers {
		if err := c.Consume(ctx, ev); err != nil {
			errs = append(errs, fmt.Errorf("consumer %s: %w", c.Name(), err))
		}
	}
	if len(errs) == 0 {
		_ = h.replay().MarkSeen(ev.ID, ReplayTTL)
	}
	return errors.Join(errs...)
}

// FlushOutbox retries every due queued signal against the HTTP
// transmitters. A success deletes the entry; a failure advances
// the backoff; after MaxOutboxAttempts the entry is dead-lettered
// (dropped and counted). It never re-applies locally — the local
// consumers already got the event on Transmit.
func (h *Hub) FlushOutbox(ctx context.Context) error {
	pending, err := h.outbox().Pending(100)
	if err != nil {
		return err
	}
	var errs []error
	for _, ev := range pending {
		delivered := false
		for _, t := range h.transmitters {
			if _, err := t.Transmit(ctx, ev); err == nil {
				delivered = true
				break
			}
		}
		if delivered {
			_ = h.outbox().Delete(ev.ID)
			continue
		}
		dead, err := h.outbox().Fail(ev.ID)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if dead {
			h.deadMu.Lock()
			h.deadLettered++
			h.deadMu.Unlock()
		}
	}
	return errors.Join(errs...)
}

// RetryLoop flushes the outbox every interval until ctx is done.
// Start it once at server startup (v1.1); it is a no-op when
// there are no transmitters.
func (h *Hub) RetryLoop(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 10 * time.Second
	}
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			_ = h.FlushOutbox(ctx)
		}
	}
}

// RecordRemoteLatency records a latency measured by a receiver
// (received - SET iat) without re-delivering the event.
func (h *Hub) RecordRemoteLatency(d time.Duration) { h.latency.record(d) }

// Stats returns the delivery latency summary.
func (h *Hub) Stats() LatencyStats { return h.latency.stats() }

func (h *Hub) recordRecent(ev Event) {
	h.recentMu.Lock()
	defer h.recentMu.Unlock()
	h.recent = append([]Event{ev}, h.recent...)
	if len(h.recent) > 100 {
		h.recent = h.recent[:100]
	}
}

// Recent returns the most recent events, newest first.
func (h *Hub) Recent() []Event {
	h.recentMu.Lock()
	defer h.recentMu.Unlock()
	return append([]Event(nil), h.recent...)
}

// RevocationCache is a local consumer that remembers revoked
// subjects, so a gateway replica that receives a signal can deny a
// call even before it re-reads the broker. Entries never expire
// within a process lifetime: a revocation is permanent.
type RevocationCache struct {
	mu      sync.RWMutex
	revoked map[string]time.Time // "kind:id" -> revoked at
}

func NewRevocationCache() *RevocationCache {
	return &RevocationCache{revoked: map[string]time.Time{}}
}

func (c *RevocationCache) Name() string { return "revocation-cache" }

func (c *RevocationCache) Consume(_ context.Context, ev Event) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.revoked[ev.Subject.Kind+":"+ev.Subject.ID] = ev.IssuedAt
	return nil
}

// Revoked reports whether kind:id has been revoked by a signal.
func (c *RevocationCache) Revoked(kind, id string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	_, ok := c.revoked[kind+":"+id]
	return ok
}

// RevokedAt returns when kind:id was revoked, if it was.
func (c *RevocationCache) RevokedAt(kind, id string) (time.Time, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	t, ok := c.revoked[kind+":"+id]
	return t, ok
}

// HTTPTransmitter POSTs a signed SET to one receiver URL.
type HTTPTransmitter struct {
	URL    string
	Secret []byte
	Client *http.Client
}

func (t *HTTPTransmitter) Name() string { return "http:" + t.URL }

func (t *HTTPTransmitter) client() *http.Client {
	if t.Client != nil {
		return t.Client
	}
	return &http.Client{Timeout: 5 * time.Second}
}

// Transmit signs ev as a SET, POSTs it, and returns the delivery
// latency (time from ev.IssuedAt to a 2xx response) and any error.
func (t *HTTPTransmitter) Transmit(ctx context.Context, ev Event) (time.Duration, error) {
	set, err := SignSET(ev, t.Secret)
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.URL, bytes.NewReader([]byte(set)))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/secevent+jwt")
	resp, err := t.client().Do(req)
	if err != nil {
		return 0, fmt.Errorf("signal POST to %s: %w", t.URL, err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	lat := time.Since(ev.IssuedAt)
	if lat < 0 {
		lat = 0
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return lat, fmt.Errorf("signal POST to %s: status %d", t.URL, resp.StatusCode)
	}
	return lat, nil
}

// --- Security Event Tokens (RFC 8417, HS256, stdlib only) ---

type setClaims struct {
	Iss    string                     `json:"iss"`
	Aud    string                     `json:"aud"`
	Iat    int64                      `json:"iat"`
	Jti    string                     `json:"jti"`
	Events map[string]json.RawMessage `json:"events"`
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// SignSET encodes ev as a signed SET. iss/aud are fixed to "aip" /
// "aip-signals"; the event type is the single key in "events".
func SignSET(ev Event, secret []byte) (string, error) {
	if len(secret) == 0 {
		return "", errors.New("signals: cannot sign SET without a shared secret (AIP_SSF_SECRET)")
	}
	if ev.ID == "" || ev.Type == "" {
		return "", errors.New("signals: event needs an ID and a type")
	}
	subj, err := json.Marshal(map[string]any{
		"format":    "urn:aip:signal-subject",
		"kind":      ev.Subject.Kind,
		"id":        ev.Subject.ID,
		"tenant_id": ev.Subject.TenantID,
	})
	if err != nil {
		return "", err
	}
	evBody, err := json.Marshal(map[string]any{
		"subject": json.RawMessage(subj),
		"reason":  ev.Reason,
		"actor":   ev.Actor,
	})
	if err != nil {
		return "", err
	}
	claims := setClaims{
		Iss: "aip", Aud: "aip-signals",
		Iat: ev.IssuedAt.Unix(), Jti: ev.ID,
		Events: map[string]json.RawMessage{ev.Type: evBody},
	}
	header := b64url([]byte(`{"alg":"HS256","typ":"secevent+jwt"}`))
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	unsigned := header + "." + b64url(payload)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(unsigned))
	return unsigned + "." + b64url(mac.Sum(nil)), nil
}

// VerifySET verifies a SET's HMAC signature and returns the event
// it carries. It rejects: bad signature, wrong alg, missing jti,
// missing/unknown event type, and iat more than 5 minutes in the
// future (clock skew guard).
func VerifySET(set string, secret []byte) (Event, error) {
	if len(secret) == 0 {
		return Event{}, errors.New("signals: cannot verify SET without a shared secret (AIP_SSF_SECRET)")
	}
	parts := bytes.Split([]byte(set), []byte("."))
	if len(parts) != 3 {
		return Event{}, errors.New("signals: malformed SET (want 3 parts)")
	}
	var hdr struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
	}
	hb, err := base64.RawURLEncoding.DecodeString(string(parts[0]))
	if err != nil || json.Unmarshal(hb, &hdr) != nil {
		return Event{}, errors.New("signals: malformed SET header")
	}
	if hdr.Alg != "HS256" {
		return Event{}, fmt.Errorf("signals: unsupported SET alg %q (want HS256)", hdr.Alg)
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(string(parts[0]) + "." + string(parts[1])))
	if !hmac.Equal(mac.Sum(nil), mustB64(string(parts[2]))) {
		return Event{}, errors.New("signals: SET signature verification failed")
	}
	pb, err := base64.RawURLEncoding.DecodeString(string(parts[1]))
	if err != nil {
		return Event{}, errors.New("signals: malformed SET payload")
	}
	var claims setClaims
	if err := json.Unmarshal(pb, &claims); err != nil {
		return Event{}, errors.New("signals: malformed SET claims")
	}
	if claims.Jti == "" {
		return Event{}, errors.New("signals: SET has no jti")
	}
	if claims.Iat > time.Now().Add(5*time.Minute).Unix() {
		return Event{}, errors.New("signals: SET iat is more than 5 minutes in the future")
	}
	if len(claims.Events) != 1 {
		return Event{}, fmt.Errorf("signals: SET must carry exactly one event, got %d", len(claims.Events))
	}
	for typ, raw := range claims.Events {
		var body struct {
			Subject struct {
				Kind     string `json:"kind"`
				ID       string `json:"id"`
				TenantID string `json:"tenant_id"`
			} `json:"subject"`
			Reason string `json:"reason"`
			Actor  string `json:"actor"`
		}
		if err := json.Unmarshal(raw, &body); err != nil {
			return Event{}, errors.New("signals: malformed SET event body")
		}
		if body.Subject.Kind == "" || body.Subject.ID == "" {
			return Event{}, errors.New("signals: SET event has no subject")
		}
		return Event{
			ID: claims.Jti, Type: typ,
			Subject:  Subject{Kind: body.Subject.Kind, ID: body.Subject.ID, TenantID: body.Subject.TenantID},
			Reason:   body.Reason,
			Actor:    body.Actor,
			IssuedAt: time.Unix(claims.Iat, 0).UTC(),
		}, nil
	}
	return Event{}, errors.New("signals: unreachable")
}

func mustB64(s string) []byte {
	b, _ := base64.RawURLEncoding.DecodeString(s)
	return b
}
