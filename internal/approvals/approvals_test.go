package approvals

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
)

func testService() (*Service, *store.DB) {
	db := store.New("")
	now := time.Now()
	db.Tenants["tnt"] = &store.Tenant{ID: "tnt", Name: "Acme"}
	db.Agents["agt"] = &store.Agent{ID: "agt", TenantID: "tnt", TeamID: "team", Name: "reviewer", SPIFFEID: "spiffe://a.example/agents/r"}
	db.Grants["grt"] = &store.Grant{ID: "grt", TenantID: "tnt", UserID: "usr-user1", AgentID: "agt", PermissionSet: "Send email", Services: []string{"api.github.com"}, ExpiresAt: now.Add(time.Hour)}
	svc := &Service{DB: db, Now: func() time.Time { return now }}
	return svc, db
}

func mkUser(id, tenant, email string, role store.Role) *store.User {
	return &store.User{ID: id, TenantID: tenant, Email: email, Role: role}
}

func createReq(tool string) CreateRequest {
	return CreateRequest{
		TenantID: "tnt", TeamID: "team", AgentID: "agt", UserID: "usr-user1",
		GrantID: "grt", SessionID: "ses", Tool: tool, Destination: "api.github.com",
		Arguments:      map[string]any{"to": "boss@example.com", "subject": "hi"},
		SessionHistory: "session ses: 0 prior calls", Reason: "high-impact tool requires human approval",
	}
}

func TestCreateClassifiesAndDefaults(t *testing.T) {
	svc, _ := testService()
	// email.send -> "send", one approver.
	a, err := svc.Create(createReq("email.send"))
	if err != nil {
		t.Fatal(err)
	}
	if a.ActionClass != "send" || a.ApprovalsNeeded != 1 || a.Status != store.ApprovalPending {
		t.Fatalf("send approval: %+v", a)
	}
	if a.ExpiresAt.Sub(a.RequestedAt) != DefaultExpiry {
		t.Fatalf("default expiry must be %v, got %v", DefaultExpiry, a.ExpiresAt.Sub(a.RequestedAt))
	}
	// repo.delete -> "delete" (critical), two approvers by default.
	b, err := svc.Create(createReq("repo.delete"))
	if err != nil {
		t.Fatal(err)
	}
	if b.ActionClass != "delete" || b.ApprovalsNeeded != 2 {
		t.Fatalf("delete approval must need 2 approvers, got %+v", b)
	}
	// A policy opting out of the second approver is honoured.
	svc.Policies = func(string) []*store.Policy {
		return []*store.Policy{{ID: "pol", TenantID: "tnt", SingleApproverCritical: true}}
	}
	c, err := svc.Create(createReq("repo.delete"))
	if err != nil {
		t.Fatal(err)
	}
	if c.ApprovalsNeeded != 1 {
		t.Fatalf("opt-out policy must reduce critical approvals to 1, got %d", c.ApprovalsNeeded)
	}
}

func TestApproveSingleApprover(t *testing.T) {
	svc, db := testService()
	a, _ := svc.Create(createReq("email.send"))
	admin := mkUser("usr-admin", "tnt", "admin@acme.example", store.RoleTenantAdmin)
	got, err := svc.Approve(a.ID, admin)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != store.ApprovalApproved {
		t.Fatalf("one approval must approve a 1-approver request, got %s", got.Status)
	}
	if len(got.Decisions) != 1 || got.Decisions[0].ApproverEmail != "admin@acme.example" {
		t.Fatalf("decision must record the approver: %+v", got.Decisions)
	}
	// Audit records the approval with the approver's identity.
	found := false
	for _, e := range db.AuditList("tnt", 10) {
		if e.Action == "approval_approved" && strings.Contains(e.Detail, "admin@acme.example") {
			found = true
		}
	}
	if !found {
		t.Fatal("approval_approved audit event missing or lacks approver identity")
	}
	// A second vote on an approved approval is refused.
	if _, err := svc.Approve(a.ID, mkUser("usr-secops", "tnt", "secops@acme.example", store.RoleSecOps)); err == nil {
		t.Fatal("approving a non-pending approval must fail")
	}
}

func TestSecondApproverFlow(t *testing.T) {
	svc, _ := testService()
	a, _ := svc.Create(createReq("repo.delete"))
	admin := mkUser("usr-admin", "tnt", "admin@acme.example", store.RoleTenantAdmin)
	secops := mkUser("usr-secops", "tnt", "secops@acme.example", store.RoleSecOps)
	got, err := svc.Approve(a.ID, admin)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != store.ApprovalPending {
		t.Fatalf("critical approval must stay pending after 1 of 2 approvals, got %s", got.Status)
	}
	// Same approver twice does not count as the second approver.
	if _, err := svc.Approve(a.ID, admin); !errorsIs(err, ErrAlreadyVoted) {
		t.Fatalf("same approver twice must be ErrAlreadyVoted, got %v", err)
	}
	got, err = svc.Approve(a.ID, secops)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != store.ApprovalApproved || len(got.Decisions) != 2 {
		t.Fatalf("two distinct approvers must approve, got %+v", got)
	}
}

func errorsIs(err error, target error) bool {
	return errors.Is(err, target)
}

func TestSelfApprovalForbidden(t *testing.T) {
	svc, _ := testService()
	a, _ := svc.Create(createReq("email.send"))
	// The grant's user (usr-user1) may not approve a call on their own behalf.
	if _, err := svc.Approve(a.ID, mkUser("usr-user1", "tnt", "user1@acme.example", store.RoleUser)); !errorsIs(err, ErrSelfApproval) {
		t.Fatalf("self-approval must be ErrSelfApproval, got %v", err)
	}
	if _, err := svc.Deny(a.ID, mkUser("usr-user1", "tnt", "user1@acme.example", store.RoleUser), ""); !errorsIs(err, ErrSelfApproval) {
		t.Fatalf("self-denial must be ErrSelfApproval, got %v", err)
	}
	// Cross-tenant approver is refused.
	if _, err := svc.Approve(a.ID, mkUser("usr-admin2", "tnt2", "admin@other.example", store.RoleTenantAdmin)); err == nil {
		t.Fatal("cross-tenant approver must be refused")
	}
}

func TestDenyEndsApproval(t *testing.T) {
	svc, db := testService()
	a, _ := svc.Create(createReq("repo.delete"))
	admin := mkUser("usr-admin", "tnt", "admin@acme.example", store.RoleTenantAdmin)
	got, err := svc.Deny(a.ID, admin, "too risky")
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != store.ApprovalDenied {
		t.Fatalf("denial must end the approval, got %s", got.Status)
	}
	// One denial is enough even when two approvers were needed.
	if _, err := svc.Approve(a.ID, mkUser("usr-secops", "tnt", "secops@acme.example", store.RoleSecOps)); err == nil {
		t.Fatal("approving a denied approval must fail")
	}
	found := false
	for _, e := range db.AuditList("tnt", 10) {
		if e.Action == "approval_denied" && strings.Contains(e.Detail, "too risky") {
			found = true
		}
	}
	if !found {
		t.Fatal("approval_denied audit event missing")
	}
}

func TestExpiry(t *testing.T) {
	now := time.Now()
	db := store.New("")
	svc := &Service{DB: db, Now: func() time.Time { return now }}
	a, err := svc.Create(CreateRequest{TenantID: "tnt", AgentID: "agt", UserID: "u", GrantID: "grt", SessionID: "ses", Tool: "email.send", Destination: "api.github.com", ExpiresIn: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	// Move time past expiry: reads and decisions must see it expired.
	svc.Now = func() time.Time { return now.Add(2 * time.Minute) }
	got, ok := svc.Get(a.ID)
	if !ok || got.Status != store.ApprovalExpired {
		t.Fatalf("expired approval must read as expired, got %+v %v", got, ok)
	}
	if _, err := svc.Approve(a.ID, mkUser("usr-admin", "tnt", "admin@acme.example", store.RoleTenantAdmin)); !errorsIs(err, ErrExpired) {
		t.Fatalf("approving an expired approval must be ErrExpired, got %v", err)
	}
	// Expiry is audited exactly once (Get already expired it; the
	// Approve path must not double-audit).
	n := 0
	for _, e := range db.AuditList("tnt", 20) {
		if e.Action == "approval_expired" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("expiry must be audited once, got %d events", n)
	}
}

func TestValidateForResume(t *testing.T) {
	svc, _ := testService()
	a, _ := svc.Create(createReq("email.send"))
	call := ResumeCall{AgentID: "agt", GrantID: "grt", SessionID: "ses", Tool: "email.send", Audience: "api.github.com"}
	// Pending is not resumable.
	if _, err := svc.ValidateForResume(a.ID, call); !errorsIs(err, ErrNotApproved) {
		t.Fatalf("pending approval must not resume, got %v", err)
	}
	admin := mkUser("usr-admin", "tnt", "admin@acme.example", store.RoleTenantAdmin)
	if _, err := svc.Approve(a.ID, admin); err != nil {
		t.Fatal(err)
	}
	// Binding mismatch: a different tool, session, grant or audience.
	for _, bad := range []ResumeCall{
		{AgentID: "agt", GrantID: "grt", SessionID: "ses", Tool: "money.spend", Audience: "api.github.com"},
		{AgentID: "agt", GrantID: "grt", SessionID: "other", Tool: "email.send", Audience: "api.github.com"},
		{AgentID: "agt", GrantID: "other", SessionID: "ses", Tool: "email.send", Audience: "api.github.com"},
		{AgentID: "agt", GrantID: "grt", SessionID: "ses", Tool: "email.send", Audience: "evil.example"},
	} {
		if _, err := svc.ValidateForResume(a.ID, bad); !errorsIs(err, ErrBindingMismatch) {
			t.Fatalf("mismatched resume %+v must be ErrBindingMismatch, got %v", bad, err)
		}
	}
	// Exact match validates, then consumption is single-use.
	got, err := svc.ValidateForResume(a.ID, call)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Consume(got); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ValidateForResume(a.ID, call); !errorsIs(err, ErrConsumed) {
		t.Fatalf("consumed approval must not resume again, got %v", err)
	}
}

func TestRedactArguments(t *testing.T) {
	args := map[string]any{
		"to": "boss@example.com", "subject": "Q3 report",
		"api_key": "sk-live-123", "password": "hunter2",
		"nested": map[string]any{"refresh_token": "rt-1", "amount": 42},
		"tags":   []any{"a", "b"},
	}
	out := RedactArguments(args)
	if out["to"] != "boss@example.com" || out["subject"] != "Q3 report" {
		t.Fatalf("innocent arguments must pass through: %v", out)
	}
	if out["api_key"] != "[redacted]" || out["password"] != "[redacted]" {
		t.Fatalf("secret arguments must be redacted: %v", out)
	}
	nested, ok := out["nested"].(map[string]any)
	if !ok || nested["refresh_token"] != "[redacted]" || nested["amount"] != 42 {
		t.Fatalf("nested redaction must work: %v", out["nested"])
	}
	if args["api_key"] != "sk-live-123" {
		t.Fatal("redaction must not mutate the caller's map")
	}
}

func TestListNewestFirst(t *testing.T) {
	svc, _ := testService()
	now := time.Now()
	svc.Now = func() time.Time { return now }
	if _, err := svc.Create(createReq("email.send")); err != nil {
		t.Fatal(err)
	}
	svc.Now = func() time.Time { return now.Add(time.Second) }
	second, err := svc.Create(createReq("money.spend"))
	if err != nil {
		t.Fatal(err)
	}
	list := svc.List("tnt")
	if len(list) != 2 || list[0].ID != second.ID {
		t.Fatalf("list must be newest-first, got %v", list)
	}
}
