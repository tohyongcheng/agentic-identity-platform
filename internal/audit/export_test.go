package audit

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
)

func testEvent(id string) *store.AuditEvent {
	exp := time.Now().Add(5 * time.Minute)
	return &store.AuditEvent{ID: id, Timestamp: time.Now(), TenantID: "tnt-a",
		Actor: "agent", Action: "exchange", Decision: "allow",
		PermissionSet: "read-email", TokenExpiresAt: &exp,
		Seq: 1, PrevHash: "", Hash: "abc123"}
}

func TestFileSinkAppendsJSONL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "siem.jsonl")
	s := &FileSink{Path: path}
	if err := s.Export(testEvent("e1")); err != nil {
		t.Fatal(err)
	}
	if err := s.Export(testEvent("e2")); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 JSONL lines, got %d: %s", len(lines), b)
	}
	var ev store.AuditEvent
	if err := json.Unmarshal([]byte(lines[0]), &ev); err != nil {
		t.Fatal(err)
	}
	if ev.ID != "e1" || ev.Hash != "abc123" || ev.PermissionSet != "read-email" {
		t.Fatalf("file sink must preserve the chained event, got %+v", ev)
	}
	// Export after Close reopens the file.
	if err := s.Export(testEvent("e3")); err != nil {
		t.Fatal(err)
	}
}

func TestWebhookSinkPostsWithBearerAndRetries(t *testing.T) {
	var attempts int64
	var gotAuth string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt64(&attempts, 1)
		gotAuth = r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		gotBody = b
		if n == 1 {
			w.WriteHeader(500) // first attempt fails: retry once
			return
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()
	s := &WebhookSink{URL: srv.URL, Token: "siem-token", RetryOnce: true}
	if err := s.Export(testEvent("e1")); err != nil {
		t.Fatal(err)
	}
	if attempts != 2 {
		t.Fatalf("5xx must be retried once, got %d attempts", attempts)
	}
	if gotAuth != "Bearer siem-token" {
		t.Fatalf("webhook must send the bearer token, got %q", gotAuth)
	}
	if !strings.Contains(string(gotBody), `"id":"e1"`) {
		t.Fatalf("webhook body must contain the event, got %s", gotBody)
	}
}

func TestWebhookSinkNoRetryOn4xx(t *testing.T) {
	var attempts int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&attempts, 1)
		w.WriteHeader(400)
	}))
	defer srv.Close()
	s := &WebhookSink{URL: srv.URL, RetryOnce: true}
	if err := s.Export(testEvent("e1")); err == nil {
		t.Fatal("4xx must be an error")
	}
	if attempts != 1 {
		t.Fatalf("4xx must not be retried, got %d attempts", attempts)
	}
}

func TestMultiExporterAttemptsAllSinks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "siem.jsonl")
	m := &MultiExporter{Sinks: []store.AuditExporter{
		&FileSink{Path: path},
		&WebhookSink{URL: "http://127.0.0.1:1/nope"}, // refused: must not stop the file sink
	}}
	if err := m.Export(testEvent("e1")); err == nil {
		t.Fatal("multi exporter must report the failing sink")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"id":"e1"`) {
		t.Fatal("file sink must still have received the event")
	}
}

func TestCountingExporter(t *testing.T) {
	c := &CountingExporter{Inner: &WebhookSink{URL: "http://127.0.0.1:1/nope"}}
	_ = c.Export(testEvent("e1"))
	_ = c.Export(testEvent("e2"))
	n, last := c.Failures()
	if n != 2 || last == "" {
		t.Fatalf("counting exporter must record 2 failures, got %d %q", n, last)
	}
}

func TestExportNow(t *testing.T) {
	path := filepath.Join(t.TempDir(), "siem.jsonl")
	s := &FileSink{Path: path}
	events := []*store.AuditEvent{testEvent("e1"), testEvent("e2"), testEvent("e3")}
	n, err := ExportNow(events, s)
	if err != nil || n != 3 {
		t.Fatalf("export-now must send all events, got n=%d err=%v", n, err)
	}
	b, _ := os.ReadFile(path)
	if strings.Count(string(b), "\n") != 3 {
		t.Fatalf("expected 3 exported lines, got %q", b)
	}
}
