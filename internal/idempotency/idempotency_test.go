package idempotency

import (
	"bytes"
	"fmt"
	"testing"
	"time"
)

func TestGetPutRoundTrip(t *testing.T) {
	s := New()
	if _, _, ok := s.Get(Key("/v1/mint", "tnt", "k1")); ok {
		t.Fatal("empty store returned a hit")
	}
	s.Put(Key("/v1/mint", "tnt", "k1"), 200, []byte(`{"lease_id":"l1"}`))
	status, body, ok := s.Get(Key("/v1/mint", "tnt", "k1"))
	if !ok || status != 200 || !bytes.Equal(body, []byte(`{"lease_id":"l1"}`)) {
		t.Fatalf("replay mismatch: %d %s %v", status, body, ok)
	}
	// Tenant scoping: same client key in another tenant is a miss.
	if _, _, ok := s.Get(Key("/v1/mint", "other", "k1")); ok {
		t.Fatal("key replayed across tenants")
	}
	// Endpoint scoping: same key on another endpoint is a miss.
	if _, _, ok := s.Get(Key("/v1/exchange", "tnt", "k1")); ok {
		t.Fatal("key replayed across endpoints")
	}
}

func TestExpiry(t *testing.T) {
	s := New()
	s.Put("k", 200, []byte("x"))
	// Back-date the entry past TTL (via the in-memory backend).
	s.mem.mu.Lock()
	s.mem.entries["k"].storedAt = time.Now().Add(-25 * time.Hour)
	s.mem.mu.Unlock()
	if _, _, ok := s.Get("k"); ok {
		t.Fatal("expired entry was replayed")
	}
}

func TestCapEvictsOldest(t *testing.T) {
	s := New()
	for i := 0; i < MaxEntries+5; i++ {
		s.Put(Key("/v1/mint", "tnt", fmt.Sprintf("key-%d", i)), 200, []byte("x"))
	}
	if s.Len() > MaxEntries {
		t.Fatalf("store grew past cap: %d", s.Len())
	}
	if _, _, ok := s.Get(Key("/v1/mint", "tnt", "key-0")); ok {
		t.Fatal("oldest entry was not evicted")
	}
}

func TestConcurrentAccess(t *testing.T) {
	s := New()
	done := make(chan struct{})
	for i := 0; i < 8; i++ {
		go func(n int) {
			for j := 0; j < 200; j++ {
				k := Key("/v1/mint", "tnt", "k")
				s.Put(k, 200, []byte("v"))
				s.Get(k)
			}
			done <- struct{}{}
		}(i)
	}
	for i := 0; i < 8; i++ {
		<-done
	}
}
