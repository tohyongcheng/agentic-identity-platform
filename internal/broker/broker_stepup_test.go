package broker

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
)

// stepUpBroker is testBroker with a policy that steps email.send up
// for human approval (AllowedTools includes it, HighImpactTools does).
func stepUpBroker(t *testing.T) *Broker {
	t.Helper()
	b, _ := testBroker(t)
	pol, _ := b.DB.Policy("pol")
	pol.AllowedTools = []string{"http.fetch", "email.send", "repo.delete"}
	pol.HighImpactTools = []string{"email.send", "repo.delete"}
	if err := b.DB.PutPolicy(pol); err != nil {
		t.Fatal(err)
	}
	return b
}

func stepUpReq(tool string) ExchangeRequest {
	return ExchangeRequest{
		AgentID: "agt", SessionID: "ses", GrantID: "grt",
		Audience: "api.github.com", Tool: tool,
		Arguments: map[string]any{"to": "boss@example.com", "api_key": "sk-live-1"},
	}
}

func TestExchangeStepUpCreatesApproval(t *testing.T) {
	b := stepUpBroker(t)
	_, err := b.Exchange(stepUpReq("email.send"))
	var stepUp *StepUpError
	if !errors.As(err, &stepUp) {
		t.Fatalf("high-impact exchange must return *StepUpError, got %v", err)
	}
	if stepUp.ApprovalID == "" {
		t.Fatal("step-up error must carry the approval ID")
	}
	a, ok := b.DB.Approval(stepUp.ApprovalID)
	if !ok || a.Status != store.ApprovalPending {
		t.Fatalf("approval must exist and be pending, got %+v %v", a, ok)
	}
	if a.ActionClass != "send" || a.Tool != "email.send" || a.GrantID != "grt" {
		t.Fatalf("approval must bind the call: %+v", a)
	}
	// The exact arguments are recorded, redacted for logging.
	if a.Arguments["to"] != "boss@example.com" || a.Arguments["api_key"] != "[redacted]" {
		t.Fatalf("approval arguments must be stored redacted: %v", a.Arguments)
	}
	// The step-up is audited.
	found := false
	for _, e := range b.DB.AuditList("tnt", 10) {
		if e.Action == "exchange" && e.Decision == "step_up" {
			found = true
		}
	}
	if !found {
		t.Fatal("step-up exchange must audit decision=step_up")
	}
}

func TestExchangeResumeAfterApproval(t *testing.T) {
	b := stepUpBroker(t)
	_, err := b.Exchange(stepUpReq("email.send"))
	var stepUp *StepUpError
	if !errors.As(err, &stepUp) {
		t.Fatalf("expected step-up, got %v", err)
	}
	// Resume before approval is refused.
	req := stepUpReq("email.send")
	req.ApprovalID = stepUp.ApprovalID
	if _, err := b.Exchange(req); err == nil {
		t.Fatal("resuming a pending approval must fail")
	}
	// Approve (the grant user "usr" may not approve; an admin can).
	admin := &store.User{ID: "usr-admin", TenantID: "tnt", Email: "admin@acme.example", Role: store.RoleTenantAdmin}
	if _, err := b.approvalsSvc().Approve(stepUp.ApprovalID, admin); err != nil {
		t.Fatalf("approve: %v", err)
	}
	// Resume mints the token exactly once.
	res, err := b.Exchange(req)
	if err != nil {
		t.Fatalf("resumed exchange: %v", err)
	}
	if res.AccessToken == "" {
		t.Fatal("resumed exchange must mint a token")
	}
	a, _ := b.DB.Approval(stepUp.ApprovalID)
	if a.Status != store.ApprovalConsumed {
		t.Fatalf("approval must be consumed after one resumed exchange, got %s", a.Status)
	}
	// A second resume with the same approval is refused.
	if _, err := b.Exchange(req); err == nil || !strings.Contains(err.Error(), "already_consumed") {
		t.Fatalf("second resume must fail with already_consumed, got %v", err)
	}
}

func TestExchangeResumeBindingMismatch(t *testing.T) {
	b := stepUpBroker(t)
	_, err := b.Exchange(stepUpReq("email.send"))
	var stepUp *StepUpError
	if !errors.As(err, &stepUp) {
		t.Fatalf("expected step-up, got %v", err)
	}
	admin := &store.User{ID: "usr-admin", TenantID: "tnt", Email: "admin@acme.example", Role: store.RoleTenantAdmin}
	if _, err := b.approvalsSvc().Approve(stepUp.ApprovalID, admin); err != nil {
		t.Fatal(err)
	}
	// Same approval, different tool: refused — the approval binds one call.
	req := stepUpReq("money.spend")
	req.ApprovalID = stepUp.ApprovalID
	if _, err := b.Exchange(req); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("mismatched resume must fail, got %v", err)
	}
}

func TestExchangeResumeExpiredApproval(t *testing.T) {
	b := stepUpBroker(t)
	now := time.Now()
	b.Now = func() time.Time { return now }
	_, err := b.Exchange(stepUpReq("email.send"))
	var stepUp *StepUpError
	if !errors.As(err, &stepUp) {
		t.Fatalf("expected step-up, got %v", err)
	}
	// Approve, then move time past the 15-minute expiry.
	admin := &store.User{ID: "usr-admin", TenantID: "tnt", Email: "admin@acme.example", Role: store.RoleTenantAdmin}
	if _, err := b.approvalsSvc().Approve(stepUp.ApprovalID, admin); err != nil {
		t.Fatal(err)
	}
	b.Now = func() time.Time { return now.Add(16 * time.Minute) }
	req := stepUpReq("email.send")
	req.ApprovalID = stepUp.ApprovalID
	if _, err := b.Exchange(req); err == nil {
		t.Fatal("resuming an expired approval must fail")
	}
}

func TestSecondApproverRequiredForDelete(t *testing.T) {
	b := stepUpBroker(t)
	_, err := b.Exchange(stepUpReq("repo.delete"))
	var stepUp *StepUpError
	if !errors.As(err, &stepUp) {
		t.Fatalf("expected step-up, got %v", err)
	}
	a, _ := b.DB.Approval(stepUp.ApprovalID)
	if a.ActionClass != "delete" || a.ApprovalsNeeded != 2 {
		t.Fatalf("delete must be critical with 2 approvers, got %+v", a)
	}
	admin := &store.User{ID: "usr-admin", TenantID: "tnt", Email: "admin@acme.example", Role: store.RoleTenantAdmin}
	if _, err := b.approvalsSvc().Approve(stepUp.ApprovalID, admin); err != nil {
		t.Fatal(err)
	}
	// One approval is not enough for a critical action.
	req := stepUpReq("repo.delete")
	req.ApprovalID = stepUp.ApprovalID
	if _, err := b.Exchange(req); err == nil {
		t.Fatal("resuming after only 1 of 2 approvals must fail")
	}
	secops := &store.User{ID: "usr-secops", TenantID: "tnt", Email: "secops@acme.example", Role: store.RoleSecOps}
	if _, err := b.approvalsSvc().Approve(stepUp.ApprovalID, secops); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Exchange(req); err != nil {
		t.Fatalf("resumed exchange after 2 approvals: %v", err)
	}
}
