// Package idempotency implements Idempotency-Key replay for the
// credential-minting endpoints (v1.0, spec §13). A retry with the same
// key, endpoint and tenant returns the stored response instead of
// minting a second token or lease — a client retry after a network
// drop must never create a second live credential.
//
// Scope and limits, stated honestly:
//   - The default store is in-process memory. In server mode with
//     Postgres, the store is backed by the shared Postgres table
//     (see Backend; v1.1): every replica replays from the same
//     table, so a retry routed to a different replica still
//     replays instead of minting twice. In local/laptop mode the
//     in-memory backend is used (single process — already shared).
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

// memoryBackend is the in-process Backend.
type memoryBackend struct {
	mu      sync.Mutex
	entries map[string]*entry
	order   []string // insertion order, for eviction
}

func newMemoryBackend() *memoryBackend { return &memoryBackend{entries: map[string]*entry{}} }

func (b *memoryBackend) Get(key string) (int, []byte, bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	e, found := b.entries[key]
	if !found {
		return 0, nil, false, nil
	}
	if time.Since(e.storedAt) > TTL {
		delete(b.entries, key)
		return 0, nil, false, nil
	}
	out := make([]byte, len(e.body))
	copy(out, e.body)
	return e.status, out, true, nil
}

func (b *memoryBackend) Put(key string, status int, body []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, exists := b.entries[key]; exists {
		return nil // first writer wins
	}
	b.order = append(b.order, key)
	for len(b.order) > MaxEntries {
		oldest := b.order[0]
		b.order = b.order[1:]
		delete(b.entries, oldest)
	}
	cp := make([]byte, len(body))
	copy(cp, body)
	b.entries[key] = &entry{status: status, body: cp, storedAt: time.Now()}
	return nil
}

func (b *memoryBackend) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.entries)
}

// Store is a thread-safe idempotency-key store over a Backend.
type Store struct {
	backend Backend
	mem     *memoryBackend // non-nil only for the default store (Len)
}

// New returns a Store over the in-memory backend.
func New() *Store {
	m := newMemoryBackend()
	return &Store{backend: m, mem: m}
}

// NewWithBackend returns a Store over the given Backend. A nil
// backend falls back to the in-memory backend.
func NewWithBackend(b Backend) *Store {
	if b == nil {
		return New()
	}
	return &Store{backend: b}
}

// Key scopes a client key to one endpoint and tenant. The tenant is
// part of the key so a key from tenant A can never replay tenant B's
// response.
func Key(endpoint, tenantID, clientKey string) string {
	return endpoint + "|" + tenantID + "|" + clientKey
}

// Get returns the stored response for key, if it is still within TTL.
// A backend error is treated as a miss (fail-open on replay only:
// the caller mints a fresh token rather than failing the call).
func (s *Store) Get(key string) (status int, body []byte, ok bool) {
	status, body, ok, _ = s.backend.Get(key)
	return status, body, ok
}

// Put stores a successful response for key. A backend error is
// swallowed: the response was already delivered to the caller, and
// a failed record must not fail the call (the next retry simply
// mints again — the same behaviour as the pre-v1.1 store losing a
// record on restart).
func (s *Store) Put(key string, status int, body []byte) {
	_ = s.backend.Put(key, status, body)
}

// Len returns the number of stored entries (for tests /
// observability). For a non-memory backend it returns -1.
func (s *Store) Len() int {
	if s.mem == nil {
		return -1
	}
	return s.mem.Len()
}
