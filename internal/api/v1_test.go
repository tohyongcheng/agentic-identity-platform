package api

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
)

func decodeBodyStr(t *testing.T, s string) map[string]any {
	t.Helper()
	var v map[string]any
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		t.Fatalf("decode %q: %v", s, err)
	}
	return v
}

// TestMintIdempotency: the same Idempotency-Key returns the original
// lease instead of minting a second live secret.
func TestMintIdempotency(t *testing.T) {
	srv, db := testServer(t)
	cookie := login(t, srv, "admin@acme.example")
	headers := map[string]string{"Idempotency-Key": "mint-key-1"}
	body := map[string]any{"tenant_id": "tnt", "agent_id": "agt", "kind": "db-password", "ttl_seconds": 900}

	rec1 := doReq(t, srv, "POST", "/v1/mint", body, cookie, headers)
	if rec1.Code != 200 {
		t.Fatalf("first mint: %d %s", rec1.Code, rec1.Body.String())
	}
	lease1 := decodeBodyStr(t, rec1.Body.String())["lease_id"].(string)

	rec2 := doReq(t, srv, "POST", "/v1/mint", body, cookie, headers)
	if rec2.Code != 200 {
		t.Fatalf("replayed mint: %d %s", rec2.Code, rec2.Body.String())
	}
	lease2 := decodeBodyStr(t, rec2.Body.String())["lease_id"].(string)
	if lease1 != lease2 {
		t.Fatalf("replay minted a second lease: %s vs %s", lease1, lease2)
	}
	if rec2.Header().Get("X-Idempotency-Replayed") != "true" {
		t.Fatal("replayed response missing X-Idempotency-Replayed header")
	}
	if len(db.Leases) != 1 {
		t.Fatalf("want exactly 1 lease in the store, got %d", len(db.Leases))
	}
	// A different key mints a new lease.
	rec3 := doReq(t, srv, "POST", "/v1/mint", body, cookie, map[string]string{"Idempotency-Key": "mint-key-2"})
	if rec3.Code != 200 {
		t.Fatalf("second key mint: %d", rec3.Code)
	}
	if decodeBodyStr(t, rec3.Body.String())["lease_id"].(string) == lease1 {
		t.Fatal("different idempotency key returned the same lease")
	}
	if len(db.Leases) != 2 {
		t.Fatalf("want 2 leases after second key, got %d", len(db.Leases))
	}
}

// TestExchangeIdempotency: the same key returns the identical token
// body (the demo provider mints a fresh random token per call, so an
// identical body proves replay, not a second mint).
func TestExchangeIdempotency(t *testing.T) {
	srv, _ := testServer(t)
	cookie := login(t, srv, "admin@acme.example")
	headers := map[string]string{"Idempotency-Key": "ex-key-1"}
	body := map[string]any{"grant_id": "grt", "agent_id": "agt", "session_id": "ses", "audience": "api.github.com", "tool": "http.fetch"}

	rec1 := doReq(t, srv, "POST", "/v1/exchange", body, cookie, headers)
	if rec1.Code != 200 {
		t.Fatalf("first exchange: %d %s", rec1.Code, rec1.Body.String())
	}
	rec2 := doReq(t, srv, "POST", "/v1/exchange", body, cookie, headers)
	if rec2.Code != 200 {
		t.Fatalf("replayed exchange: %d %s", rec2.Code, rec2.Body.String())
	}
	if rec1.Body.String() != rec2.Body.String() {
		t.Fatalf("replay returned a different token:\n%s\n%s", rec1.Body.String(), rec2.Body.String())
	}
	if rec2.Header().Get("X-Idempotency-Replayed") != "true" {
		t.Fatal("replayed exchange missing X-Idempotency-Replayed header")
	}
}

// TestListPagination walks a cursor-paginated list end to end and
// sees every grant exactly once.
func TestListPagination(t *testing.T) {
	srv, db := testServer(t)
	now := time.Now()
	for i := 0; i < 5; i++ {
		id := "grt-p" + string(rune('a'+i))
		db.Grants[id] = &store.Grant{ID: id, TenantID: "tnt", UserID: "usr-user1", AgentID: "agt",
			PermissionSet: "P", Services: []string{"api.github.com"}, ExpiresAt: now.Add(time.Hour)}
	}
	cookie := login(t, srv, "user1@acme.example")
	seen := map[string]bool{}
	cursor := ""
	pages := 0
	for {
		path := "/v1/grants?limit=2"
		if cursor != "" {
			path += "&cursor=" + cursor
		}
		rec := doReq(t, srv, "GET", path, nil, cookie, nil)
		if rec.Code != 200 {
			t.Fatalf("grants page: %d %s", rec.Code, rec.Body.String())
		}
		v := decodeBodyStr(t, rec.Body.String())
		grants, _ := v["grants"].([]any)
		if len(grants) > 2 {
			t.Fatalf("page larger than limit: %d", len(grants))
		}
		for _, g := range grants {
			id := g.(map[string]any)["id"].(string)
			if seen[id] {
				t.Fatalf("grant %s seen twice", id)
			}
			seen[id] = true
		}
		pages++
		next, _ := v["next_cursor"].(string)
		if next == "" {
			break
		}
		cursor = next
		if pages > 10 {
			t.Fatal("pagination did not terminate")
		}
	}
	// Seeded grt + grt-expired (both user1, tenant tnt) + 5 new grants.
	if len(seen) != 7 {
		t.Fatalf("walked %d grants, want 7", len(seen))
	}
	// limit is clamped to the max.
	rec := doReq(t, srv, "GET", "/v1/grants?limit=9999", nil, cookie, nil)
	if rec.Code != 200 {
		t.Fatalf("clamped limit: %d", rec.Code)
	}
}

// TestPaginationHelper: unit-level cursor behaviour.
func TestPaginationHelper(t *testing.T) {
	items := []string{"a", "b", "c", "d", "e"}
	id := func(s string) string { return s }
	page, next := paginate(items, id, pageParams{limit: 2})
	if len(page) != 2 || page[0] != "a" || next == "" {
		t.Fatalf("first page: %v next=%q", page, next)
	}
	page, next = paginate(items, id, pageParams{limit: 2, cursor: next})
	if len(page) != 2 || page[0] != "c" || next == "" {
		t.Fatalf("second page: %v next=%q", page, next)
	}
	page, next = paginate(items, id, pageParams{limit: 2, cursor: next})
	if len(page) != 1 || page[0] != "e" || next != "" {
		t.Fatalf("last page: %v next=%q", page, next)
	}
	// Unknown cursor starts from the beginning.
	page, _ = paginate(items, id, pageParams{limit: 2, cursor: "bogus!!"})
	if len(page) != 2 || page[0] != "a" {
		t.Fatalf("bogus cursor: %v", page)
	}
}

func TestSessionsResource(t *testing.T) {
	srv, _ := testServer(t)
	cookie := login(t, srv, "user1@acme.example")
	rec := doReq(t, srv, "GET", "/v1/sessions", nil, cookie, nil)
	if rec.Code != 200 {
		t.Fatalf("list sessions: %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"id":"ses"`) {
		t.Fatalf("seeded session missing: %s", rec.Body.String())
	}
	rec = doReq(t, srv, "GET", "/v1/sessions/ses", nil, cookie, nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"id":"ses"`) {
		t.Fatalf("get session: %d %s", rec.Code, rec.Body.String())
	}
	// Cross-tenant session is a 404, not a leak.
	rec = doReq(t, srv, "GET", "/v1/sessions/ses2", nil, cookie, nil)
	if rec.Code != 404 {
		t.Fatalf("cross-tenant session: %d, want 404", rec.Code)
	}
}

func TestRevocationsResource(t *testing.T) {
	srv, _ := testServer(t)
	admin := login(t, srv, "admin@acme.example")
	rec := doReq(t, srv, "POST", "/v1/revoke", map[string]any{"kind": "grant", "id": "grt", "reason": "test"}, admin, nil)
	if rec.Code != 200 {
		t.Fatalf("revoke: %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, srv, "GET", "/v1/revocations", nil, admin, nil)
	if rec.Code != 200 {
		t.Fatalf("list revocations: %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"action":"revoke"`) {
		t.Fatalf("revocation event missing: %s", rec.Body.String())
	}
}

func TestPermissionSetsAndToolsResources(t *testing.T) {
	srv, _ := testServer(t)
	cookie := login(t, srv, "user1@acme.example")
	rec := doReq(t, srv, "GET", "/v1/permission-sets", nil, cookie, nil)
	if rec.Code != 200 {
		t.Fatalf("permission-sets: %d %s", rec.Code, rec.Body.String())
	}
	v := decodeBodyStr(t, rec.Body.String())
	sets, _ := v["permission_sets"].([]any)
	if len(sets) != 1 {
		t.Fatalf("want 1 permission set, got %d: %s", len(sets), rec.Body.String())
	}
	if sets[0].(map[string]any)["grant_count"].(float64) != 2 {
		// Seeded grt + grt-expired share the "Read GitHub" set.
		t.Fatalf("grant_count wrong: %s", rec.Body.String())
	}
	rec = doReq(t, srv, "GET", "/v1/policy-tools", nil, cookie, nil)
	if rec.Code != 200 {
		t.Fatalf("tools: %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"name":"http.fetch"`) || !strings.Contains(rec.Body.String(), `"status":"allowed"`) {
		t.Fatalf("tools view missing seeded tool: %s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"name":"email.send"`) || !strings.Contains(rec.Body.String(), `"status":"high_impact"`) {
		t.Fatalf("tools view missing high-impact tool: %s", rec.Body.String())
	}
}
