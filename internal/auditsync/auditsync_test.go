package auditsync

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
)

func seedDB(t *testing.T, n int) *store.DB {
	t.Helper()
	db := store.New("")
	for i := 0; i < n; i++ {
		db.AuditAppend(&store.AuditEvent{
			ID: "evt-" + string(rune('a'+i)), Timestamp: time.Now().Add(time.Duration(i) * time.Second),
			TenantID: "tnt", Actor: "agent", Action: "exchange", Decision: "allow",
		})
	}
	return db
}

func TestSyncHappyPathAndIdempotentRetry(t *testing.T) {
	db := seedDB(t, 3)
	var mu sync.Mutex
	received := 0
	batches := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sync-token" {
			w.WriteHeader(401)
			return
		}
		var body struct {
			Source string              `json:"source"`
			Events []*store.AuditEvent `json:"events"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode batch: %v", err)
		}
		mu.Lock()
		received += len(body.Events)
		batches++
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"accepted": len(body.Events), "duplicates": 0})
	}))
	defer srv.Close()

	syncer := &Syncer{DB: db, TeamServerURL: srv.URL, Token: "sync-token"}
	n, err := syncer.Sync(t.Context())
	if err != nil || n != 3 {
		t.Fatalf("first sync: accepted=%d err=%v", n, err)
	}
	if syncer.Pending() != 0 {
		t.Fatalf("pending after sync must be 0, got %d", syncer.Pending())
	}
	// Second sync: nothing new, no HTTP call.
	n, err = syncer.Sync(t.Context())
	if err != nil || n != 0 {
		t.Fatalf("second sync must be a no-op: %d %v", n, err)
	}
	mu.Lock()
	if batches != 1 {
		t.Fatalf("second sync must not POST again, batches=%d", batches)
	}
	mu.Unlock()
	// One more event -> only that one is sent.
	db.AuditAppend(&store.AuditEvent{ID: "evt-d", Timestamp: time.Now().Add(10 * time.Second), TenantID: "tnt", Actor: "agent", Action: "revoke", Decision: "allow"})
	n, err = syncer.Sync(t.Context())
	if err != nil || n != 1 {
		t.Fatalf("incremental sync: %d %v", n, err)
	}
	if received != 4 {
		t.Fatalf("total received must be 4, got %d", received)
	}
}

func TestSyncOfflineRetriesWithoutLosingEvents(t *testing.T) {
	db := seedDB(t, 2)
	syncer := &Syncer{DB: db, TeamServerURL: "http://127.0.0.1:1", Token: "x"}
	if _, err := syncer.Sync(t.Context()); err == nil {
		t.Fatal("sync to a dead server must fail")
	}
	if syncer.Pending() != 2 {
		t.Fatalf("pending must stay 2 after a failed sync, got %d", syncer.Pending())
	}
	if syncer.LastError() == "" {
		t.Fatal("last error must be recorded after a failed sync")
	}
	// Now bring up a real server and retry: the same events go.
	var got int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Events []*store.AuditEvent `json:"events"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		got = len(body.Events)
		_ = json.NewEncoder(w).Encode(map[string]any{"accepted": got, "duplicates": 0})
	}))
	defer srv.Close()
	syncer.TeamServerURL = srv.URL
	n, err := syncer.Sync(t.Context())
	if err != nil || n != 2 || got != 2 {
		t.Fatalf("retry sync: accepted=%d got=%d err=%v", n, got, err)
	}
}

func TestSyncNoTeamServer(t *testing.T) {
	syncer := &Syncer{DB: seedDB(t, 1)}
	if _, err := syncer.Sync(t.Context()); err == nil {
		t.Fatal("sync with no team server must fail")
	}
}

func TestSyncServerErrorLeavesWatermark(t *testing.T) {
	db := seedDB(t, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
		_, _ = w.Write([]byte("boom"))
	}))
	defer srv.Close()
	syncer := &Syncer{DB: db, TeamServerURL: srv.URL, Token: "x"}
	if _, err := syncer.Sync(t.Context()); err == nil {
		t.Fatal("500 from team server must fail sync")
	}
	if syncer.Pending() != 1 {
		t.Fatalf("pending must stay 1 after 500, got %d", syncer.Pending())
	}
}

func TestWatermarkPersistsAcrossSyncers(t *testing.T) {
	dir := t.TempDir()
	db := seedDB(t, 2)
	var got int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Events []*store.AuditEvent `json:"events"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		got = len(body.Events)
		_ = json.NewEncoder(w).Encode(map[string]any{"accepted": got, "duplicates": 0})
	}))
	defer srv.Close()
	s1 := &Syncer{DB: db, TeamServerURL: srv.URL, Token: "x", WatermarkPath: dir + "/wm.json"}
	if n, err := s1.Sync(t.Context()); err != nil || n != 2 {
		t.Fatalf("sync1: %d %v", n, err)
	}
	// A fresh Syncer loading the same watermark must send nothing.
	s2 := &Syncer{DB: db, TeamServerURL: srv.URL, Token: "x", WatermarkPath: dir + "/wm.json"}
	s2.LoadWatermark()
	got = -1
	if n, err := s2.Sync(t.Context()); err != nil || n != 0 {
		t.Fatalf("sync2 after watermark reload must be no-op: %d %v", n, err)
	}
	if got != -1 {
		t.Fatal("sync2 must not POST at all")
	}
}
