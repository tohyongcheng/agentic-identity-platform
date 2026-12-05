package registry

import (
	"errors"
	"testing"
	"time"
)

// memStore is an in-memory Store for persistence tests.
type memStore struct {
	tools map[string]*Tool
	cards map[string]*SignedCard
}

func newMemStore() *memStore {
	return &memStore{tools: map[string]*Tool{}, cards: map[string]*SignedCard{}}
}

func (m *memStore) PutTool(t *Tool) error {
	cp := *t
	m.tools[t.ID] = &cp
	return nil
}
func (m *memStore) GetTool(id string) (*Tool, bool, error) {
	t, ok := m.tools[id]
	return t, ok, nil
}
func (m *memStore) ListTools(tenantID string) ([]*Tool, error) {
	var out []*Tool
	for _, t := range m.tools {
		if t.TenantID == tenantID {
			out = append(out, t)
		}
	}
	return out, nil
}
func (m *memStore) ListAllTools() ([]*Tool, error) {
	var out []*Tool
	for _, t := range m.tools {
		out = append(out, t)
	}
	return out, nil
}
func (m *memStore) PutCard(c *SignedCard) error {
	cp := *c
	cp.Revoked = false
	m.cards[c.Card.AgentID] = &cp
	return nil
}
func (m *memStore) GetCard(agentID string) (*SignedCard, bool, error) {
	c, ok := m.cards[agentID]
	if ok && c.Revoked {
		return nil, false, nil
	}
	return c, ok, nil
}
func (m *memStore) ListCards() ([]*SignedCard, error) {
	var out []*SignedCard
	for _, c := range m.cards {
		out = append(out, c)
	}
	return out, nil
}
func (m *memStore) ListRevokedCards(tenantID string) ([]*SignedCard, error) {
	var out []*SignedCard
	for _, c := range m.cards {
		if c.Card.TenantID == tenantID && c.Revoked {
			out = append(out, c)
		}
	}
	return out, nil
}
func (m *memStore) RevokeCard(agentID, tenantID string) error {
	c, ok := m.cards[agentID]
	if !ok || c.Card.TenantID != tenantID {
		return ErrCardNotFound
	}
	c.Revoked = true
	return nil
}

// testSeed is a fixed card-signing seed so two registries over the
// same store verify each other's cards (a fresh New(nil) would
// generate an ephemeral key and reject them as foreign-issued).
var testSeed = []byte("0123456789abcdef0123456789abcdef")

// TestRegistryPersistsAndLoads (v1.1): tools and cards written
// through to a Store survive a fresh Registry loading from it.
func TestRegistryPersistsAndLoads(t *testing.T) {
	st := newMemStore()
	r := New(testSeed)
	if err := r.SetStore(st); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Register("tool_1", "tnt", "http.fetch", "fetch a URL",
		map[string]any{"type": "object"}, "api.github.com", "1", "admin"); err != nil {
		t.Fatalf("Register: %v", err)
	}
	card, err := r.IssueCard(AgentCard{AgentID: "agt", TenantID: "tnt", Name: "a",
		URL: "https://x.example", ValidUntil: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatalf("IssueCard: %v", err)
	}
	// A fresh registry over the same store sees both.
	r2 := New(testSeed)
	if err := r2.SetStore(st); err != nil {
		t.Fatal(err)
	}
	if got, ok := r2.ByName("tnt", "http.fetch"); !ok || got.ID != "tool_1" {
		t.Fatalf("tool did not survive reload: %+v %v", got, ok)
	}
	if got, ok := r2.Card("agt"); !ok || got.Card.AgentID != card.Card.AgentID {
		t.Fatalf("card did not survive reload: %+v %v", got, ok)
	}
	if err := r2.VerifyCard(card); err != nil {
		t.Fatalf("reloaded card does not verify: %v", err)
	}
}

// TestRegistryCardRevocationSurvivesReload (v1.1): a revoked card
// never verifies again, even after a restart (reload).
func TestRegistryCardRevocationSurvivesReload(t *testing.T) {
	st := newMemStore()
	r := New(testSeed)
	if err := r.SetStore(st); err != nil {
		t.Fatal(err)
	}
	card, err := r.IssueCard(AgentCard{AgentID: "agt", TenantID: "tnt", Name: "a",
		URL: "https://x.example", ValidUntil: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.RevokeCard("agt", "tnt"); err != nil {
		t.Fatalf("RevokeCard: %v", err)
	}
	if err := r.VerifyCard(card); !errors.Is(err, ErrCardRevoked) {
		t.Fatalf("revoked card verified: %v", err)
	}
	// Reload: the revocation must still hold.
	r2 := New(testSeed)
	if err := r2.SetStore(st); err != nil {
		t.Fatal(err)
	}
	got, ok := r2.Card("agt")
	if !ok {
		t.Fatal("revoked card vanished on reload (want it present but revoked)")
	}
	if err := r2.VerifyCard(got); !errors.Is(err, ErrCardRevoked) {
		t.Fatalf("revoked card verified after reload: %v", err)
	}
	// Re-issuing clears the revocation.
	if _, err := r2.IssueCard(AgentCard{AgentID: "agt", TenantID: "tnt", Name: "a",
		URL: "https://x.example", ValidUntil: time.Now().Add(time.Hour)}); err != nil {
		t.Fatalf("re-issue after revoke: %v", err)
	}
	got, _ = r2.Card("agt")
	if err := r2.VerifyCard(got); err != nil {
		t.Fatalf("re-issued card does not verify: %v", err)
	}
}

// TestRegistryStoreFailureRefusesRegistration: a registration
// that cannot be persisted is not registered in memory either.
func TestRegistryStoreFailureRefusesRegistration(t *testing.T) {
	st := &failingStore{}
	r := New(nil)
	r.store = st // install directly; SetStore would fail on load
	if _, err := r.Register("tool_1", "tnt", "http.fetch", "fetch", nil, "", "", "admin"); err == nil {
		t.Fatal("registration succeeded despite a failing store")
	}
	if _, ok := r.ByName("tnt", "http.fetch"); ok {
		t.Fatal("failed registration is present in memory")
	}
}

type failingStore struct{}

func (f *failingStore) PutTool(t *Tool) error { return errors.New("store down") }
func (f *failingStore) GetTool(id string) (*Tool, bool, error) {
	return nil, false, nil
}
func (f *failingStore) ListTools(tenantID string) ([]*Tool, error) { return nil, nil }
func (f *failingStore) ListAllTools() ([]*Tool, error)             { return nil, nil }
func (f *failingStore) PutCard(c *SignedCard) error                { return errors.New("store down") }
func (f *failingStore) GetCard(agentID string) (*SignedCard, bool, error) {
	return nil, false, nil
}
func (f *failingStore) ListCards() ([]*SignedCard, error) { return nil, nil }
func (f *failingStore) ListRevokedCards(tenantID string) ([]*SignedCard, error) {
	return nil, nil
}
func (f *failingStore) RevokeCard(agentID, tenantID string) error {
	return errors.New("store down")
}
