// Package auditsync implements audit sync from a local (laptop) mode
// instance to a team server.
//
// Design (v0.3): at-least-once, idempotent by event ID. The local
// instance keeps a watermark (last synced event ID, persisted to a
// JSON file when WatermarkPath is set). Sync() reads the local audit
// log oldest-first, skips events at/before the watermark, and POSTs
// the rest in one batch to {TeamServer}/v1/audit/sync with a bearer
// token. The watermark advances only after a successful POST, so a
// failed / offline sync retries the same events later — nothing is
// lost, and the team server dedupes by event ID, so a retried batch
// cannot double-count. Events are never modified in transit; the
// sync payload is the events as stored.
//
// Tamper note: events are hash-chained per tenant (v0.4c, spec
// §11). A synced copy is verified standalone on receipt and then
// re-chained locally; the source instance remains authoritative
// for its own chain. A copy whose hash does not recompute is
// rejected, never stored.
package auditsync

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/observability"
	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
)

// Syncer syncs audit events from a local store to a team server.
type Syncer struct {
	DB            store.Store
	TeamServerURL string
	Token         string // bearer token for the team server (AIP_TEAM_SERVER_TOKEN)
	HTTPClient    *http.Client
	WatermarkPath string // "" = in-memory watermark only
	// Obs is the observability provider (nil = no-op).
	Obs *observability.Provider

	mu           sync.Mutex
	lastSyncedID string
	lastSyncAt   time.Time
	lastError    string
	pending      int
}

func (s *Syncer) client() *http.Client {
	if s.HTTPClient != nil {
		return s.HTTPClient
	}
	return &http.Client{Timeout: 15 * time.Second}
}

// LoadWatermark reads a persisted watermark, if any.
func (s *Syncer) LoadWatermark() {
	if s.WatermarkPath == "" {
		return
	}
	b, err := os.ReadFile(s.WatermarkPath)
	if err != nil {
		return
	}
	var wm struct {
		LastEventID string    `json:"last_event_id"`
		LastSyncAt  time.Time `json:"last_sync_at"`
	}
	if json.Unmarshal(b, &wm) == nil {
		s.lastSyncedID = wm.LastEventID
		s.lastSyncAt = wm.LastSyncAt
	}
}

func (s *Syncer) saveWatermark() {
	if s.WatermarkPath == "" {
		return
	}
	b, _ := json.Marshal(map[string]any{"last_event_id": s.lastSyncedID, "last_sync_at": s.lastSyncAt})
	_ = os.MkdirAll(filepath.Dir(s.WatermarkPath), 0o700)
	_ = os.WriteFile(s.WatermarkPath, b, 0o600)
}

// Status reports the sync state for /v1/audit/sync/status.
func (s *Syncer) Status() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	pending := 0
	if s.DB != nil {
		events := s.DB.AuditList("", 10000)
		sort.Slice(events, func(i, j int) bool {
			if events[i].Timestamp.Equal(events[j].Timestamp) {
				return events[i].ID < events[j].ID
			}
			return events[i].Timestamp.Before(events[j].Timestamp)
		})
		seen := s.lastSyncedID == ""
		for _, e := range events {
			if seen {
				pending++
			}
			if e.ID == s.lastSyncedID {
				seen = true
			}
		}
	}
	return map[string]any{
		"team_server": s.TeamServerURL, "configured": s.TeamServerURL != "",
		"last_event_id": s.lastSyncedID, "last_sync_at": s.lastSyncAt,
		"last_error": s.lastError, "pending": pending,
	}
}

// Pending returns the number of unsynced events.
func (s *Syncer) Pending() int {
	st := s.Status()
	if n, ok := st["pending"].(int); ok {
		return n
	}
	return 0
}

func (s *Syncer) LastError() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastError
}

// Sync pushes unsynced events to the team server. It returns the
// number of events accepted. On any failure it returns 0 and an
// error, and the watermark is unchanged so the next Sync retries.
func (s *Syncer) Sync(ctx context.Context) (int, error) {
	ctx, span := s.Obs.Start(ctx, "auditsync", "auditsync.sync",
		observability.Attr("aip.team_server_host", hostOf(s.TeamServerURL)))
	defer span.End()
	if s.TeamServerURL == "" {
		err := fmt.Errorf("audit sync: no team server configured (AIP_TEAM_SERVER)")
		s.Obs.RecordError(ctx, span, "auditsync", "sync", err)
		return 0, err
	}
	events := s.DB.AuditList("", 10000)
	// AuditList is newest-first; sync oldest-first.
	sort.Slice(events, func(i, j int) bool {
		if events[i].Timestamp.Equal(events[j].Timestamp) {
			return events[i].ID < events[j].ID
		}
		return events[i].Timestamp.Before(events[j].Timestamp)
	})
	s.mu.Lock()
	wm := s.lastSyncedID
	s.mu.Unlock()
	var todo []*store.AuditEvent
	seen := wm == ""
	for _, e := range events {
		if seen {
			todo = append(todo, e)
		}
		if e.ID == wm {
			seen = true
		}
	}
	if len(todo) == 0 {
		return 0, nil
	}
	payload, err := json.Marshal(map[string]any{
		"source": "local", "events": todo,
	})
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.TeamServerURL+"/v1/audit/sync", bytes.NewReader(payload))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	if s.Token != "" {
		req.Header.Set("Authorization", "Bearer "+s.Token)
	}
	resp, err := s.client().Do(req)
	if err != nil {
		s.setError(err.Error())
		s.Obs.RecordError(ctx, span, "auditsync", "sync", err)
		s.Obs.RecordAuditSync(ctx, "error", 0)
		return 0, fmt.Errorf("audit sync: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		msg := fmt.Sprintf("team server returned %d: %s", resp.StatusCode, string(body))
		s.setError(msg)
		s.Obs.RecordError(ctx, span, "auditsync", "sync", fmt.Errorf("%s", msg))
		s.Obs.RecordAuditSync(ctx, "error", 0)
		return 0, fmt.Errorf("audit sync: %s", msg)
	}
	var result struct {
		Accepted   int `json:"accepted"`
		Duplicates int `json:"duplicates"`
	}
	_ = json.Unmarshal(body, &result)
	// Advance the watermark to the last event we sent, even if the
	// server counted some as duplicates — they are already there.
	s.mu.Lock()
	s.lastSyncedID = todo[len(todo)-1].ID
	s.lastSyncAt = time.Now()
	s.lastError = ""
	s.mu.Unlock()
	s.saveWatermark()
	s.Obs.RecordAuditSync(ctx, "allow", result.Accepted)
	return result.Accepted, nil
}

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

func (s *Syncer) setError(msg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastError = msg
}
