package api

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/audit"
	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
)

// TestAuditVerifyEndpoint covers GET /v1/audit/verify: a clean chain
// verifies, a tampered event answers 409, and a non-admin is forced
// onto their own tenant.
func TestAuditVerifyEndpoint(t *testing.T) {
	srv, db, client, base := e2eServer(t)
	_ = srv
	db.AuditAppend(&store.AuditEvent{ID: "evt-1", Timestamp: time.Now(), TenantID: "tnt", Actor: "a", Action: "exchange", Decision: "allow"})
	db.AuditAppend(&store.AuditEvent{ID: "evt-2", Timestamp: time.Now(), TenantID: "tnt", Actor: "a", Action: "revoke", Decision: "allow"})

	// Dev login as admin, then verify.
	if code, _ := e2ePost(t, client, base+"/auth/dev-login", map[string]any{"email": "admin@acme.example"}); code != 200 {
		t.Fatalf("dev login must succeed, got %d", code)
	}
	code, body := e2eGet(t, client, base+"/v1/audit/verify?tenant_id=tnt")
	if code != 200 || !strings.Contains(body, `"verified":true`) {
		t.Fatalf("clean chain must verify, got %d %s", code, body)
	}
	var out struct {
		Head  string `json:"head"`
		Count int    `json:"count"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil || out.Count < 2 || out.Head == "" {
		t.Fatalf("verify must report head + count, got %s err=%v", body, err)
	}

	// A plain user cannot verify another tenant: forced onto their own.
	if code, _ := e2ePost(t, client, base+"/auth/dev-login", map[string]any{"email": "user1@acme.example"}); code != 200 {
		t.Fatalf("user dev login must succeed, got %d", code)
	}
	code, body = e2eGet(t, client, base+"/v1/audit/verify?tenant_id=tnt2")
	if code != 200 || !strings.Contains(body, `"tenant_id":"tnt"`) {
		t.Fatalf("non-admin verify must be forced to own tenant, got %d %s", code, body)
	}

	// Tamper: rewrite history in the store, as a compromised host would.
	// (After this the tnt chain is broken, so this check goes last.)
	if code, _ := e2ePost(t, client, base+"/auth/dev-login", map[string]any{"email": "admin@acme.example"}); code != 200 {
		t.Fatalf("admin re-login must succeed, got %d", code)
	}
	db.Audit[0].Detail = "forged by attacker"
	code, body = e2eGet(t, client, base+"/v1/audit/verify?tenant_id=tnt")
	if code != 409 || !strings.Contains(body, `"verified":false`) {
		t.Fatalf("tampered chain must answer 409 verified:false, got %d %s", code, body)
	}
	if !strings.Contains(body, "hash mismatch") {
		t.Fatalf("verify error must name the tamper, got %s", body)
	}
}

// TestAuditPruneEndpoint covers POST /v1/audit/prune: old events go,
// the chain still verifies, and the retention schedule is stored.
func TestAuditPruneEndpoint(t *testing.T) {
	_, db, client, base := e2eServer(t)
	now := time.Now()
	db.AuditAppend(&store.AuditEvent{ID: "evt-old", Timestamp: now.Add(-200 * 24 * time.Hour), TenantID: "tnt", Actor: "a", Action: "login", Decision: "allow"})
	db.AuditAppend(&store.AuditEvent{ID: "evt-new", Timestamp: now, TenantID: "tnt", Actor: "a", Action: "exchange", Decision: "allow"})

	if code, _ := e2ePost(t, client, base+"/auth/dev-login", map[string]any{"email": "admin@acme.example"}); code != 200 {
		t.Fatalf("dev login must succeed, got %d", code)
	}
	code, body := e2ePost(t, client, base+"/v1/audit/prune", map[string]any{"tenant_id": "tnt", "retention_days": 90})
	if code != 200 || !strings.Contains(body, `"pruned":1`) {
		t.Fatalf("prune must remove 1 old event, got %d %s", code, body)
	}
	ids := map[string]bool{}
	for _, e := range db.AuditList("tnt", 10) {
		ids[e.ID] = true
	}
	if ids["evt-old"] {
		t.Fatal("pruned event must be gone")
	}
	if !ids["evt-new"] {
		t.Fatal("recent event must remain after prune")
	}
	// The tenant's retention schedule was stored.
	if tn, ok := db.Tenant("tnt"); !ok || tn.AuditRetentionDays != 90 {
		t.Fatalf("retention schedule must be stored on the tenant, got %+v", tn)
	}
	code, body = e2eGet(t, client, base+"/v1/audit/verify?tenant_id=tnt")
	if code != 200 || !strings.Contains(body, `"verified":true`) {
		t.Fatalf("chain must verify after prune, got %d %s", code, body)
	}
	// A plain user may not prune.
	if code, _ := e2ePost(t, client, base+"/auth/dev-login", map[string]any{"email": "user1@acme.example"}); code != 200 {
		t.Fatalf("user dev login must succeed, got %d", code)
	}
	if code, _ := e2ePost(t, client, base+"/v1/audit/prune", map[string]any{"tenant_id": "tnt"}); code != 403 {
		t.Fatalf("non-admin prune must be 403, got %d", code)
	}
}

// TestAuditExportNowEndpoint covers POST /v1/audit/export-now:
// 503 with no sink, and a real JSONL export to a file sink.
func TestAuditExportNowEndpoint(t *testing.T) {
	srv, db, client, base := e2eServer(t)
	db.AuditAppend(&store.AuditEvent{ID: "evt-1", Timestamp: time.Now(), TenantID: "tnt", Actor: "a", Action: "exchange", Decision: "allow"})

	if code, _ := e2ePost(t, client, base+"/auth/dev-login", map[string]any{"email": "admin@acme.example"}); code != 200 {
		t.Fatalf("dev login must succeed, got %d", code)
	}
	if code, _ := e2ePost(t, client, base+"/v1/audit/export-now", map[string]any{"tenant_id": "tnt"}); code != 503 {
		t.Fatalf("export-now with no sink must be 503, got %d", code)
	}

	path := filepath.Join(t.TempDir(), "siem.jsonl")
	sink := &audit.FileSink{Path: path}
	srv.SIEMExporter = sink
	db.SetAuditExporter(sink)
	code, body := e2ePost(t, client, base+"/v1/audit/export-now", map[string]any{"tenant_id": "tnt"})
	if code != 200 || !strings.Contains(body, `"exported"`) {
		t.Fatalf("export-now must succeed, got %d %s", code, body)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"id":"evt-1"`) || !strings.Contains(string(b), `"hash"`) {
		t.Fatalf("exported JSONL must contain the chained event, got %s", b)
	}
}
