package store

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func appendAudit(t *testing.T, db *DB, id, tenant string, ts time.Time) *AuditEvent {
	t.Helper()
	e := &AuditEvent{ID: id, Timestamp: ts, TenantID: tenant, Actor: "agent", Action: "exchange", Decision: "allow"}
	db.AuditAppend(e)
	return e
}

func TestAuditChainSequencesAndLinks(t *testing.T) {
	db := New("")
	now := time.Now()
	e1 := appendAudit(t, db, "e1", "tnt-a", now)
	e2 := appendAudit(t, db, "e2", "tnt-a", now.Add(time.Second))
	e3 := appendAudit(t, db, "e3", "tnt-b", now) // other tenant: own chain
	if e1.Seq != 1 || e1.PrevHash != "" || e1.Hash == "" {
		t.Fatalf("genesis event must be seq 1 with empty prev_hash and a hash, got %+v", e1)
	}
	if e2.Seq != 2 || e2.PrevHash != e1.Hash {
		t.Fatalf("second event must link to the first, got %+v", e2)
	}
	if e3.Seq != 1 || e3.PrevHash != "" {
		t.Fatalf("another tenant must start its own chain at seq 1, got %+v", e3)
	}
	if head, n, err := db.AuditVerify("tnt-a"); err != nil || head != e2.Hash || n != 2 {
		t.Fatalf("verify tnt-a: head=%q n=%d err=%v", head, n, err)
	}
	if _, n, err := db.AuditVerify(""); err != nil || n != 3 {
		t.Fatalf("verify all tenants: n=%d err=%v", n, err)
	}
}

func TestAuditChainTamperDetected(t *testing.T) {
	now := time.Now()
	// Explicit cases, each on its own chain. Direct mutation of
	// the stored slice models a compromised host rewriting history
	// in the file DB.
	cases := []struct {
		name string
		fn   func(d *DB)
	}{
		{"modify detail", func(d *DB) { d.Audit[1].Detail = "forged" }},
		{"modify decision", func(d *DB) { d.Audit[0].Decision = "deny" }},
		{"modify actor", func(d *DB) { d.Audit[2].Actor = "mallory" }},
		{"modify arguments", func(d *DB) { d.Audit[1].Arguments = map[string]any{"to": "evil@example.com"} }},
		{"drop middle event", func(d *DB) { d.Audit = append(d.Audit[:1], d.Audit[2:]...) }},
		{"drop genesis event", func(d *DB) { d.Audit = d.Audit[1:] }},
		{"strip hash", func(d *DB) { d.Audit[1].Hash = "" }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := New("")
			appendAudit(t, d, "e1", "tnt-a", now)
			appendAudit(t, d, "e2", "tnt-a", now.Add(time.Second))
			appendAudit(t, d, "e3", "tnt-a", now.Add(2*time.Second))
			c.fn(d)
			if _, _, err := d.AuditVerify("tnt-a"); err == nil {
				t.Fatalf("tampered chain (%s) must fail verification", c.name)
			}
		})
	}
}

func TestAuditChainHashDeterministicAcrossReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	db := New(path)
	now := time.Now().Truncate(time.Microsecond)
	appendAudit(t, db, "e1", "tnt-a", now)
	appendAudit(t, db, "e2", "tnt-a", now.Add(time.Second))
	if err := db.Save(); err != nil {
		t.Fatal(err)
	}
	db2 := New(path)
	if err := db2.Load(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db2.AuditVerify("tnt-a"); err != nil {
		t.Fatalf("chain must verify after save/load round-trip: %v", err)
	}
	// Appending after reload continues the chain.
	appendAudit(t, db2, "e3", "tnt-a", now.Add(2*time.Second))
	if _, _, err := db2.AuditVerify("tnt-a"); err != nil {
		t.Fatalf("chain must verify after append post-reload: %v", err)
	}
}

func TestAuditPruneKeepsChainVerifiable(t *testing.T) {
	db := New("")
	now := time.Now()
	appendAudit(t, db, "e1", "tnt-a", now.Add(-100*24*time.Hour))
	appendAudit(t, db, "e2", "tnt-a", now.Add(-90*24*time.Hour))
	appendAudit(t, db, "e3", "tnt-a", now)
	appendAudit(t, db, "e4", "tnt-b", now.Add(-100*24*time.Hour))
	n, err := db.AuditPrune("tnt-a", now.Add(-30*24*time.Hour))
	if err != nil || n != 2 {
		t.Fatalf("prune must remove 2 events, got n=%d err=%v", n, err)
	}
	if got := db.AuditList("tnt-a", 10); len(got) != 1 || got[0].ID != "e3" {
		t.Fatalf("only e3 must remain for tnt-a, got %+v", got)
	}
	if _, _, err := db.AuditVerify("tnt-a"); err != nil {
		t.Fatalf("chain must still verify after prune: %v", err)
	}
	// Other tenant untouched, still verifiable.
	if _, _, err := db.AuditVerify("tnt-b"); err != nil {
		t.Fatalf("other tenant chain must still verify: %v", err)
	}
	// Appending after a prune continues from the anchor.
	e := appendAudit(t, db, "e5", "tnt-a", now.Add(time.Second))
	if e.PrevHash == "" {
		t.Fatal("post-prune event must link to the retention anchor")
	}
	if _, _, err := db.AuditVerify("tnt-a"); err != nil {
		t.Fatalf("chain must verify after append post-prune: %v", err)
	}
	// Pruning everything still verifies (empty chain, anchor kept).
	if n, err := db.AuditPrune("tnt-a", now.Add(24*time.Hour)); err != nil || n != 2 {
		t.Fatalf("full prune must remove 2, got n=%d err=%v", n, err)
	}
	if _, _, err := db.AuditVerify("tnt-a"); err != nil {
		t.Fatalf("empty pruned chain must verify: %v", err)
	}
}

func TestAuditRedactArguments(t *testing.T) {
	in := map[string]any{
		"to":      "b@example.com",
		"api_key": "SECRET",
		"nested":  map[string]any{"access_token": "SECRET", "safe": 1},
		"list":    []any{map[string]any{"password": "SECRET"}},
	}
	out := RedactArguments(in)
	if out["api_key"] != "[redacted]" || out["to"] != "b@example.com" {
		t.Fatalf("top-level redaction wrong: %+v", out)
	}
	nested := out["nested"].(map[string]any)
	if nested["access_token"] != "[redacted]" || nested["safe"] != 1 {
		t.Fatalf("nested redaction wrong: %+v", nested)
	}
	if in["api_key"] != "SECRET" {
		t.Fatal("redaction must not mutate the caller's map")
	}
	// A hashed event commits to the redacted arguments, and the
	// stored event keeps the redacted form.
	db := New("")
	db.AuditAppend(&AuditEvent{ID: "e1", Timestamp: time.Now(), TenantID: "t", Actor: "a",
		Action: "gateway_call", Decision: "allow",
		Arguments: map[string]any{"api_key": "SECRET", "url": "https://example.com"}})
	got := db.AuditList("t", 1)[0]
	if got.Arguments["api_key"] != "[redacted]" {
		t.Fatalf("stored arguments must be redacted, got %+v", got.Arguments)
	}
	if got.Arguments["url"] != "https://example.com" {
		t.Fatalf("non-secret arguments must be kept, got %+v", got.Arguments)
	}
	if _, _, err := db.AuditVerify("t"); err != nil {
		t.Fatalf("redacted chain must verify: %v", err)
	}
}

func TestAuditVerifyEmptyChain(t *testing.T) {
	db := New("")
	if head, n, err := db.AuditVerify("nope"); err != nil || head != "" || n != 0 {
		t.Fatalf("empty chain must verify with head '' n 0, got %q %d %v", head, n, err)
	}
}

func TestAuditSaveLoadPreservesChainFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	db := New(path)
	now := time.Now().Truncate(time.Microsecond)
	e := &AuditEvent{ID: "e1", Timestamp: now, TenantID: "t", Actor: "a", Action: "exchange",
		Decision: "allow", PermissionSet: "read-email", Approver: "boss@example.com",
		Arguments: map[string]any{"to": "b@example.com"}}
	db.AuditAppend(e)
	exp := time.Now().Add(5 * time.Minute).Truncate(time.Microsecond)
	e2 := &AuditEvent{ID: "e2", Timestamp: now, TenantID: "t", Actor: "a", Action: "exchange",
		Decision: "allow", TokenExpiresAt: &exp}
	db.AuditAppend(e2)
	if err := db.Save(); err != nil {
		t.Fatal(err)
	}
	db2 := New(path)
	if err := db2.Load(); err != nil {
		t.Fatal(err)
	}
	got := db2.AuditList("t", 10)
	if len(got) != 2 {
		t.Fatalf("expected 2 events after reload, got %d", len(got))
	}
	if got[1].PermissionSet != "read-email" || got[1].Approver != "boss@example.com" {
		t.Fatalf("new audit fields must round-trip, got %+v", got[1])
	}
	if got[0].TokenExpiresAt == nil || !got[0].TokenExpiresAt.Equal(exp) {
		t.Fatalf("token expiry must round-trip, got %+v", got[0].TokenExpiresAt)
	}
	if !strings.Contains(string(mustJSON(t, got)), "hash") {
		t.Fatal("saved state must include chain hashes")
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
