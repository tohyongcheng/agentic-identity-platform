package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// TestApprovalsAPI covers the full HTTP workflow: manual create,
// role-scoped inbox, approve, deny, self-approval and cross-tenant
// isolation.
func TestApprovalsAPI(t *testing.T) {
	srv, db := testServer(t)
	// The team admin needs a team to scope approvals to.
	db.Users["usr-teamadmin"].TeamID = "team"
	admin := login(t, srv, "admin@acme.example")
	secops := login(t, srv, "secops@acme.example")
	user1 := login(t, srv, "user1@acme.example")
	user2 := login(t, srv, "user2@acme.example")
	admin2 := login(t, srv, "admin@other.example")

	decode := func(recBody string) map[string]any {
		t.Helper()
		var out map[string]any
		if err := json.Unmarshal([]byte(recBody), &out); err != nil {
			t.Fatalf("response is not JSON: %q", recBody)
		}
		return out
	}
	inboxCount := func(c *http.Cookie) int {
		t.Helper()
		rec := doReq(t, srv, "GET", "/v1/approvals", nil, c, nil)
		if rec.Code != 200 {
			t.Fatalf("list approvals: %d %s", rec.Code, rec.Body.String())
		}
		list, _ := decode(rec.Body.String())["approvals"].([]any)
		return len(list)
	}

	// 1. Manual create as the grant's user (user1). Secret arguments
	// must come back redacted.
	rec := doReq(t, srv, "POST", "/v1/approvals", map[string]any{
		"grant_id": "grt", "session_id": "ses", "tool": "email.send",
		"audience":  "api.github.com",
		"arguments": map[string]any{"to": "boss@example.com", "api_key": "sk-live-1"},
	}, user1, nil)
	if rec.Code != 201 {
		t.Fatalf("create approval: %d %s", rec.Code, rec.Body.String())
	}
	created := decode(rec.Body.String())
	id, _ := created["id"].(string)
	if id == "" {
		t.Fatalf("created approval must have an id: %s", rec.Body.String())
	}
	if created["status"] != "pending" || created["action_class"] != "send" {
		t.Fatalf("created approval: %s", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "sk-live-1") {
		t.Fatal("approval response leaked a secret argument")
	}

	// 2. Inbox scoping: admin and the grant's user see it; another
	// user in the same tenant does not; another tenant's admin does not.
	if n := inboxCount(admin); n != 1 {
		t.Fatalf("admin inbox must show 1 approval, got %d", n)
	}
	if n := inboxCount(user1); n != 1 {
		t.Fatalf("grant user inbox must show 1 approval, got %d", n)
	}
	if n := inboxCount(user2); n != 0 {
		t.Fatalf("other user inbox must show 0 approvals, got %d", n)
	}
	if n := inboxCount(admin2); n != 0 {
		t.Fatalf("other tenant admin inbox must show 0 approvals, got %d", n)
	}

	// 3. Self-approval is forbidden: user1 is the grant's user.
	rec = doReq(t, srv, "POST", "/v1/approvals/"+id+"/approve", nil, user1, nil)
	if rec.Code != 403 {
		t.Fatalf("self-approval must be 403, got %d %s", rec.Code, rec.Body.String())
	}

	// 4. A plain user may not approve at all (role check).
	rec = doReq(t, srv, "POST", "/v1/approvals/"+id+"/approve", nil, user2, nil)
	if rec.Code != 403 {
		t.Fatalf("non-approver role must be 403, got %d %s", rec.Code, rec.Body.String())
	}

	// 5. Approve as admin: single-approver class becomes approved.
	rec = doReq(t, srv, "POST", "/v1/approvals/"+id+"/approve", nil, admin, nil)
	if rec.Code != 200 {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body.String())
	}
	if decode(rec.Body.String())["status"] != "approved" {
		t.Fatalf("approval must be approved: %s", rec.Body.String())
	}
	// Approving again is a conflict.
	rec = doReq(t, srv, "POST", "/v1/approvals/"+id+"/approve", nil, secops, nil)
	if rec.Code != 409 {
		t.Fatalf("second vote on an approved approval must be 409, got %d %s", rec.Code, rec.Body.String())
	}

	// 6. Critical action: two distinct approvers via the API.
	rec = doReq(t, srv, "POST", "/v1/approvals", map[string]any{
		"grant_id": "grt", "session_id": "ses", "tool": "repo.delete",
		"audience": "api.github.com",
	}, user1, nil)
	if rec.Code != 201 {
		t.Fatalf("create critical approval: %d %s", rec.Code, rec.Body.String())
	}
	critID, _ := decode(rec.Body.String())["id"].(string)
	rec = doReq(t, srv, "POST", "/v1/approvals/"+critID+"/approve", nil, admin, nil)
	if rec.Code != 200 || decode(rec.Body.String())["status"] != "pending" {
		t.Fatalf("critical approval must stay pending after 1 of 2: %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq(t, srv, "POST", "/v1/approvals/"+critID+"/approve", nil, secops, nil)
	if rec.Code != 200 || decode(rec.Body.String())["status"] != "approved" {
		t.Fatalf("critical approval must approve after 2 distinct approvers: %d %s", rec.Code, rec.Body.String())
	}

	// 7. Deny: one denial ends it, and the denial is recorded.
	rec = doReq(t, srv, "POST", "/v1/approvals", map[string]any{
		"grant_id": "grt", "session_id": "ses", "tool": "money.spend",
		"audience": "api.github.com",
	}, user1, nil)
	if rec.Code != 201 {
		t.Fatalf("create denial-target approval: %d %s", rec.Code, rec.Body.String())
	}
	denyID, _ := decode(rec.Body.String())["id"].(string)
	rec = doReq(t, srv, "POST", "/v1/approvals/"+denyID+"/deny", map[string]any{"reason": "not this week"}, secops, nil)
	if rec.Code != 200 || decode(rec.Body.String())["status"] != "denied" {
		t.Fatalf("deny must end the approval: %d %s", rec.Code, rec.Body.String())
	}
	// Audit records the denial with the approver.
	found := false
	for _, e := range db.AuditList("tnt", 50) {
		if e.Action == "approval_denied" && strings.Contains(e.Detail, "secops@acme.example") {
			found = true
		}
	}
	if !found {
		t.Fatal("approval_denied audit event missing or lacks approver identity")
	}
}
