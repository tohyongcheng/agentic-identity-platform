package store

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/idempotency"
	"github.com/tohyongcheng/agentic-identity-platform/internal/registry"
	"github.com/tohyongcheng/agentic-identity-platform/internal/signals"
)

// Shared stores (v1.1): idempotency, daily quotas, registry and
// signal replay/outbox over Postgres. Each test runs the same flow
// against the fake querier and, when DATABASE_URL is set, against a
// real Postgres 16 (fresh shared tables, dropped at the end so the
// live conformance test's fresh-DB assumption still holds).

func sharedStore(t *testing.T) *PostgresStore {
	t.Helper()
	fq := NewFakeQuerier()
	s := NewPostgresStoreWithQuerier(fq)
	if err := s.Migrate(context.Background()); err != nil {
		t.Fatalf("migrate (fake): %v", err)
	}
	return s
}

func TestSharedIdempotencyFake(t *testing.T) {
	s := sharedStore(t)
	b := s.IdempotencyBackend()
	key := idempotency.Key("/v1/mint", "tnt", "k1")
	if _, _, ok, err := b.Get(key); err != nil || ok {
		t.Fatalf("empty backend: ok=%v err=%v", ok, err)
	}
	body := []byte(`{"lease_id":"l1"}` + "\n")
	if err := b.Put(key, 200, body); err != nil {
		t.Fatalf("Put: %v", err)
	}
	status, got, ok, err := b.Get(key)
	if err != nil || !ok || status != 200 || string(got) != string(body) {
		t.Fatalf("replay mismatch: %d %q %v %v", status, got, ok, err)
	}
	// First writer wins: a second Put must not overwrite.
	if err := b.Put(key, 200, []byte(`{"lease_id":"l2"}`)); err != nil {
		t.Fatalf("second Put: %v", err)
	}
	if _, got, _, _ := b.Get(key); string(got) != string(body) {
		t.Fatalf("second Put overwrote the first response: %q", got)
	}
	// Expired rows are a miss.
	fq := s.q.(*FakeQuerier)
	fq.Tables["idempotency_keys"]["exp"] = map[string]any{
		"key": "exp", "status": 200, "body": []byte("x"),
		"expires_at": time.Now().Add(-time.Hour),
	}
	if _, _, ok, _ := b.Get("exp"); ok {
		t.Fatal("expired idempotency row was replayed")
	}
}

func TestSharedQuotaFake(t *testing.T) {
	s := sharedStore(t)
	q := s.QuotaBackend()
	day := time.Now().UTC().Format("2006-01-02")
	if team, tenant, err := q.Counts(day, "tnt", "team-a"); err != nil || team != 0 || tenant != 0 {
		t.Fatalf("empty counts: %d %d %v", team, tenant, err)
	}
	for i := 0; i < 3; i++ {
		if err := q.Increment(day, "tnt", "team-a"); err != nil {
			t.Fatalf("Increment: %v", err)
		}
	}
	if team, tenant, err := q.Counts(day, "tnt", "team-a"); err != nil || team != 3 || tenant != 3 {
		t.Fatalf("counts after 3 increments: team=%d tenant=%d err=%v", team, tenant, err)
	}
	// A second team shares the tenant count, not the team count.
	if err := q.Increment(day, "tnt", "team-b"); err != nil {
		t.Fatal(err)
	}
	if team, tenant, err := q.Counts(day, "tnt", "team-b"); err != nil || team != 1 || tenant != 4 {
		t.Fatalf("team-b counts: team=%d tenant=%d err=%v", team, tenant, err)
	}
	// Another day starts at zero.
	other := time.Now().UTC().AddDate(0, 0, 1).Format("2006-01-02")
	if team, tenant, err := q.Counts(other, "tnt", "team-a"); err != nil || team != 0 || tenant != 0 {
		t.Fatalf("next-day counts: %d %d %v", team, tenant, err)
	}
}

func TestSharedRegistryFake(t *testing.T) {
	s := sharedStore(t)
	r := s.RegistryStore()
	tool := &registry.Tool{ID: "tool_1", TenantID: "tnt", Name: "http.fetch",
		Description: "fetch a URL", InputSchema: map[string]any{"type": "object"},
		DescriptionHash: registry.DescriptionHashFor("http.fetch", "fetch a URL", map[string]any{"type": "object"}),
		CreatedAt:       time.Now()}
	if err := r.PutTool(tool); err != nil {
		t.Fatalf("PutTool: %v", err)
	}
	got, ok, err := r.GetTool("tool_1")
	if err != nil || !ok || got.Name != "http.fetch" || got.DescriptionHash != tool.DescriptionHash {
		t.Fatalf("GetTool: %+v %v %v", got, ok, err)
	}
	list, err := r.ListTools("tnt")
	if err != nil || len(list) != 1 {
		t.Fatalf("ListTools: %d %v", len(list), err)
	}
	all, err := r.ListAllTools()
	if err != nil || len(all) != 1 {
		t.Fatalf("ListAllTools: %d %v", len(all), err)
	}
	// Agent cards: issue, read back, revoke, then not servable.
	card := &registry.SignedCard{
		Card:      registry.AgentCard{AgentID: "agt", TenantID: "tnt", Name: "a", URL: "https://x.example", ValidUntil: time.Now().Add(time.Hour)},
		Signature: "sig", PublicKey: "pub",
	}
	if err := r.PutCard(card); err != nil {
		t.Fatalf("PutCard: %v", err)
	}
	gotCard, ok, err := r.GetCard("agt")
	if err != nil || !ok || gotCard.Card.Name != "a" {
		t.Fatalf("GetCard: %+v %v %v", gotCard, ok, err)
	}
	if err := r.RevokeCard("agt", "tnt"); err != nil {
		t.Fatalf("RevokeCard: %v", err)
	}
	if _, ok, _ := r.GetCard("agt"); ok {
		t.Fatal("revoked card is still servable")
	}
	revoked, err := r.ListRevokedCards("tnt")
	if err != nil || len(revoked) != 1 {
		t.Fatalf("ListRevokedCards: %d %v", len(revoked), err)
	}
	cards, err := r.ListCards()
	if err != nil || len(cards) != 1 || !cards[0].Revoked {
		t.Fatalf("ListCards: %d revoked=%v err=%v", len(cards), len(cards) > 0 && cards[0].Revoked, err)
	}
}

func TestSharedSignalReplayOutboxFake(t *testing.T) {
	s := sharedStore(t)
	rep := s.SignalReplayStore()
	if seen, err := rep.Seen("jti-1"); err != nil || seen {
		t.Fatalf("Seen on empty: %v %v", seen, err)
	}
	if err := rep.MarkSeen("jti-1", time.Hour); err != nil {
		t.Fatalf("MarkSeen: %v", err)
	}
	if seen, _ := rep.Seen("jti-1"); !seen {
		t.Fatal("jti not remembered after MarkSeen")
	}

	out := s.SignalOutboxStore()
	ev := signals.Event{ID: "sig_1", Type: signals.EventSessionRevoked,
		Subject: signals.Subject{Kind: "session", ID: "ses_1"}, IssuedAt: time.Now().Add(-time.Minute)}
	if err := out.Enqueue(ev); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	pending, err := out.Pending(10)
	if err != nil || len(pending) != 1 || pending[0].ID != "sig_1" {
		t.Fatalf("Pending: %d %v", len(pending), err)
	}
	// Fail advances the backoff; after MaxOutboxAttempts it is dead.
	for i := 0; i < signals.MaxOutboxAttempts-1; i++ {
		dead, err := out.Fail("sig_1")
		if err != nil || dead {
			t.Fatalf("Fail %d: dead=%v err=%v", i, dead, err)
		}
	}
	dead, err := out.Fail("sig_1")
	if err != nil || !dead {
		t.Fatalf("final Fail: dead=%v err=%v", dead, err)
	}
	pending, _ = out.Pending(10)
	if len(pending) != 0 {
		t.Fatalf("dead-lettered event still pending: %d", len(pending))
	}
}

// --- live Postgres ---

func liveSharedStore(t *testing.T) *PostgresStore {
	t.Helper()
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		t.Skip("no DATABASE_URL — live shared-store test not run")
	}
	s, err := OpenPostgres(context.Background(), dsn)
	if err != nil {
		t.Fatalf("open postgres: %v", err)
	}
	// Fresh shared tables for this run.
	for _, tbl := range []string{"idempotency_keys", "daily_quotas", "registry_tools", "registry_cards", "signal_replay", "signal_outbox"} {
		_ = s.q.Exec(context.Background(), "DROP TABLE IF EXISTS "+tbl+" CASCADE")
	}
	if err := s.Migrate(context.Background()); err != nil {
		t.Fatalf("migrate (live): %v", err)
	}
	t.Cleanup(func() {
		for _, tbl := range []string{"idempotency_keys", "daily_quotas", "registry_tools", "registry_cards", "signal_replay", "signal_outbox"} {
			_ = s.q.Exec(context.Background(), "DROP TABLE IF EXISTS "+tbl+" CASCADE")
		}
	})
	return s
}

func TestSharedStoresLive(t *testing.T) {
	s := liveSharedStore(t)
	// Idempotency: two separate backends (two replicas) share.
	b1 := s.IdempotencyBackend()
	b2 := s.IdempotencyBackend()
	key := idempotency.Key("/v1/mint", "tnt-live", "k1")
	body := []byte(`{"lease_id":"live-1"}` + "\n")
	if err := b1.Put(key, 200, body); err != nil {
		t.Fatalf("live Put: %v", err)
	}
	if _, got, ok, err := b2.Get(key); err != nil || !ok || string(got) != string(body) {
		t.Fatalf("live cross-replica replay: %q %v %v", got, ok, err)
	}
	// Quota: increments from two backends land in one counter.
	q1 := s.QuotaBackend()
	q2 := s.QuotaBackend()
	day := time.Now().UTC().Format("2006-01-02")
	if err := q1.Increment(day, "tnt-live", "team-live"); err != nil {
		t.Fatal(err)
	}
	if err := q2.Increment(day, "tnt-live", "team-live"); err != nil {
		t.Fatal(err)
	}
	if team, tenant, err := q1.Counts(day, "tnt-live", "team-live"); err != nil || team != 2 || tenant != 2 {
		t.Fatalf("live shared quota: team=%d tenant=%d err=%v", team, tenant, err)
	}
	// Registry + signals round-trip on live Postgres.
	r := s.RegistryStore()
	tool := &registry.Tool{ID: "tool_live", TenantID: "tnt-live", Name: "http.fetch",
		Description: "fetch", InputSchema: map[string]any{"type": "object"},
		DescriptionHash: "abc", CreatedAt: time.Now()}
	if err := r.PutTool(tool); err != nil {
		t.Fatalf("live PutTool: %v", err)
	}
	if got, ok, err := r.GetTool("tool_live"); err != nil || !ok || got.Name != "http.fetch" {
		t.Fatalf("live GetTool: %+v %v %v", got, ok, err)
	}
	rep := s.SignalReplayStore()
	if err := rep.MarkSeen("jti-live", time.Hour); err != nil {
		t.Fatal(err)
	}
	if seen, _ := rep.Seen("jti-live"); !seen {
		t.Fatal("live replay store forgot the jti")
	}
	out := s.SignalOutboxStore()
	ev := signals.Event{ID: "sig_live", Type: signals.EventSessionRevoked,
		Subject: signals.Subject{Kind: "session", ID: "ses_live"}, IssuedAt: time.Now()}
	if err := out.Enqueue(ev); err != nil {
		t.Fatalf("live Enqueue: %v", err)
	}
	pending, err := out.Pending(10)
	if err != nil || len(pending) != 1 {
		t.Fatalf("live Pending: %d %v", len(pending), err)
	}
	if err := out.Delete("sig_live"); err != nil {
		t.Fatal(err)
	}
}
