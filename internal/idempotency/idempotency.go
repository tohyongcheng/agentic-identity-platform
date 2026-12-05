// Package idempotency implements Idempotency-Key replay for the
// credential-minting endpoints (v1.0, spec §13). A retry with the same
// key, endpoint and tenant returns the stored response instead of
// minting a second token or lease — a client retry after a network
// drop must never create a second live credential.
//
// Scope and limits, stated honestly:
//   - The in-memory store (MemoryStore) is in-process. A
//     multi-replica deployment must use the Postgres-backed store
//     (PostgresStore, v1.2) so a retry replays on any replica;
//     see docs/ha.md.
//   - Only successful (200) responses are stored. Step-up 202s and
//     errors are never replayed: a 202 means "get approval, then
//     retry with approval_id", and replaying it would swallow the
//     human decision.
//   - Keys expire after 24h (lazy expiry on read; Postgres prunes
//     expired rows on write) and the in-memory store is capped at
//     10,000 entries; the oldest entries are evicted first. The
//     Postgres backend has no entry cap — rows live at most 24h and
//     are pruned on write, so the table stays bounded by one day of
//     minting traffic.
package idempotency

import (
	"sync"
	"time"
)

// TTL is how long a stored response is replayable.
const TTL = 24 * time.Hour

// MaxEntries caps the in-memory store.
const MaxEntries = 10000

// Backend is the persistence seam for idempotency records. The
// in-memory backend (memoryBackend) is the default; the Postgres
// store implements the same interface over the idempotency_keys
// table (see internal/store). A Backend must be safe for concurrent
// use. Put is first-writer-wins: a second Put for the same key must
// not overwrite the first response.
type Backend interface {
	Get(key string) (status int, body []byte, ok bool, err error)
	Put(key string, status int, body []byte) error
}

type entry struct {
	status   int
	body     []byte
	storedAt time.Time
}

// Store is the idempotency-key store interface. MemoryStore is the
// in-process implementation; PostgresStore (postgres.go) is the
// shared implementation for multi-replica deployments.
type Store interface {
	// Get returns the stored response for key, if still within TTL.
	Get(key string) (status int, body []byte, ok bool)
	// Put stores a successful response for key.
	Put(key string, status int, body []byte)
}

// MemoryStore is a thread-safe in-process idempotency-key store.
type MemoryStore struct {
	mu      sync.Mutex
	entries map[string]*entry
	order   []string // insertion order, for eviction
}

var _ Store = (*MemoryStore)(nil)

// New returns an empty MemoryStore.
func New() *MemoryStore { return &MemoryStore{entries: map[string]*entry{}} }

// Key scopes a client key to one endpoint and tenant. The tenant is
// part of the key so a key from tenant A can never replay tenant B's
// response.
func Key(endpoint, tenantID, clientKey string) string {
	return endpoint + "|" + tenantID + "|" + clientKey
}

// Get returns the stored response for key, if it is still within TTL.
func (s *MemoryStore) Get(key string) (status int, body []byte, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, found := s.entries[key]
	if !found {
		return 0, nil, false
	}
	if time.Since(e.storedAt) > TTL {
		delete(s.entries, key)
		return 0, nil, false
	}
	out := make([]byte, len(e.body))
	copy(out, e.body)
	return e.status, out, true
}

// Put stores a successful response for key.
func (s *MemoryStore) Put(key string, status int, body []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.entries[key]; !exists {
		s.order = append(s.order, key)
		for len(s.order) > MaxEntries {
			oldest := s.order[0]
			s.order = s.order[1:]
			delete(s.entries, oldest)
		}
	}
	cp := make([]byte, len(body))
	copy(cp, body)
	s.entries[key] = &entry{status: status, body: cp, storedAt: time.Now()}
}

// Len returns the number of stored entries (for tests / observability).
func (s *MemoryStore) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.entries)
}
