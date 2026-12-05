// Package audit implements near-real-time SIEM export of the
// hash-chained audit log (spec §11, v0.4c).
//
// The audit chain itself lives in internal/store (AuditAppend chains
// every event before it is stored). This package only moves chained
// events out of the platform, in the spec §11 schema, to where a
// security team can watch them:
//
//   - FileSink appends one JSON object per event (JSONL) to a file.
//     It is the simplest durable sink and the one a local/laptop
//     instance can use without any network.
//   - WebhookSink POSTs each event (or a batch, via ExportBatch) to
//     a SIEM ingestion URL with a bearer token. It retries once on
//     a 5xx / network error; a delivery failure never fails the
//     call that produced the event — the exporter reports the
//     failure and the event stays in the local chain, so a later
//     export-now run can re-send it.
//   - MultiExporter fans one event out to several sinks and
//     reports the first error.
//
// Export is best-effort by design: the local hash chain is the
// authoritative record; export is a copy. A sink that is down does
// not block exchanges, and its events are not lost —
// POST /v1/audit/export-now re-exports the last N chained events.
//
// No sink ever receives a token or secret value: events carry only
// the redacted arguments and the token expiry, never the token
// (see store.ComputeAuditHash / store.RedactArguments).
package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
)

// Exporter is implemented by store.AuditExporter; sinks below
// satisfy it. (Defined here for documentation; the interface the
// store holds is store.AuditExporter.)
type Exporter interface {
	Export(event *store.AuditEvent) error
}

// FileSink appends JSONL audit events to a file (0600). Each line is
// one chained event, in the spec §11 schema, including seq, prev_hash
// and hash so a downstream verifier can re-check the chain.
type FileSink struct {
	Path string

	mu sync.Mutex
	f  *os.File
}

func (s *FileSink) open() error {
	if s.f != nil {
		return nil
	}
	f, err := os.OpenFile(s.Path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	s.f = f
	return nil
}

// Export appends one event. It is safe for concurrent use.
func (s *FileSink) Export(event *store.AuditEvent) error {
	if event == nil {
		return nil
	}
	b, err := json.Marshal(event)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.open(); err != nil {
		return err
	}
	if _, err := s.f.Write(append(b, '\n')); err != nil {
		return err
	}
	return s.f.Sync()
}

// Close flushes and closes the file. Export after Close reopens it.
func (s *FileSink) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f == nil {
		return nil
	}
	err := s.f.Close()
	s.f = nil
	return err
}

// WebhookSink POSTs audit events as JSON to a SIEM ingestion URL.
// Token is sent as a Bearer token when set. Timeout defaults to
// 10s; RetryOnce retries a failed delivery one time after 1s.
type WebhookSink struct {
	URL    string
	Token  string // bearer <redacted> for the SIEM endpoint
	Client *http.Client
	// RetryOnce, when true, retries a 5xx / network failure once.
	RetryOnce bool
}

func (s *WebhookSink) client() *http.Client {
	if s.Client != nil {
		return s.Client
	}
	return &http.Client{Timeout: 10 * time.Second}
}

// Export POSTs one event.
func (s *WebhookSink) Export(event *store.AuditEvent) error {
	return s.ExportBatch([]*store.AuditEvent{event})
}

// ExportBatch POSTs a batch of events as a JSON array.
func (s *WebhookSink) ExportBatch(events []*store.AuditEvent) error {
	if len(events) == 0 {
		return nil
	}
	b, err := json.Marshal(events)
	if err != nil {
		return err
	}
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 && !s.RetryOnce {
			break
		}
		if attempt > 0 {
			time.Sleep(time.Second)
		}
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, s.URL, bytes.NewReader(b))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		if s.Token != "" {
			req.Header.Set("Authorization", "Bearer "+s.Token)
		}
		resp, err := s.client().Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		_ = resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}
		lastErr = fmt.Errorf("siem webhook %s: status %d", s.URL, resp.StatusCode)
		if resp.StatusCode < 500 {
			return lastErr // 4xx: retrying will not help
		}
	}
	return lastErr
}

// MultiExporter fans out to several sinks and returns the first
// error (all sinks are still attempted).
type MultiExporter struct {
	Sinks []store.AuditExporter
}

func (m *MultiExporter) Export(event *store.AuditEvent) error {
	var first error
	for _, s := range m.Sinks {
		if err := s.Export(event); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// CountingExporter wraps another exporter and counts delivery
// failures, so an operator can see a dead SIEM sink in /healthz or
// logs without the failure ever blocking the call that produced
// the event.
type CountingExporter struct {
	Inner store.AuditExporter

	mu       sync.Mutex
	failures int64
	lastErr  string
}

func (c *CountingExporter) Export(event *store.AuditEvent) error {
	err := c.Inner.Export(event)
	if err != nil {
		c.mu.Lock()
		c.failures++
		c.lastErr = err.Error()
		c.mu.Unlock()
	}
	return err
}

// Failures returns the number of failed deliveries and the last error.
func (c *CountingExporter) Failures() (int64, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.failures, c.lastErr
}

// ExportNow re-exports events (oldest first) to an exporter and
// returns how many were sent and the first error, if any. It is the
// recovery path after a sink outage: the local chain is the source
// of truth, so re-export cannot double-count on the SIEM side if
// the SIEM dedupes by event ID (the chain's event IDs are stable).
func ExportNow(events []*store.AuditEvent, exp store.AuditExporter) (int, error) {
	sent := 0
	for _, e := range events {
		if err := exp.Export(e); err != nil {
			return sent, err
		}
		sent++
	}
	return sent, nil
}
