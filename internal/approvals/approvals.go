// Package approvals implements the human step-up approval workflow
// (spec §7, v0.4a). A PDP step-up decision no longer collapses to a
// deny: the broker creates a pending Approval, a human approver
// releases it, and the original call resumes exactly once.
//
// Rules, all enforced here and covered by tests:
//   - An approval binds ONE call: agent, grant, session, tool,
//     destination and the exact (redacted) arguments. A resume whose
//     call does not match is refused.
//   - Approvals expire in minutes (default 15). Expired approvals
//     deny; expiry is applied lazily on every read/decide/resume.
//   - The approver may not be the user the agent acts for
//     (no self-approval), may not vote twice, and for critical
//     actions two DISTINCT approvers are required unless a policy
//     opts out (SingleApproverCritical).
//   - One denial ends the approval immediately, even when a second
//     approver was still needed.
//   - An approved approval is consumed by exactly one successful
//     resumed exchange; a second resume is refused.
package approvals

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/policy"
	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
)

// DefaultExpiry is how long a pending approval stays valid (spec §7:
// approval binds to a single call and "expires in minutes").
const DefaultExpiry = 15 * time.Minute

// Service is the approval workflow. DB is the only state; Now is
// injectable for tests (defaults to time.Now).
type Service struct {
	DB  store.Store
	Now func() time.Time
	// Policies returns the policies applicable to a tenant, used to
	// decide whether a critical action needs a second approver.
	// Nil means "default": critical actions need two approvers.
	Policies func(tenantID string) []*store.Policy
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Service) policiesFor(tenantID string) []*store.Policy {
	if s.Policies != nil {
		return s.Policies(tenantID)
	}
	return nil
}

func (s *Service) audit(a *store.Approval, actor, action, decision, detail string) {
	permissionSet := ""
	if g, ok := s.DB.Grant(a.GrantID); ok {
		permissionSet = g.PermissionSet
	}
	// Approver is the human who released the call — only meaningful
	// on the approve/deny events (spec §11); the request, expiry
	// and consume events have no approver.
	approver := ""
	if action == "approval_approved" || action == "approval_denied" {
		approver = actor
	}
	s.DB.AuditAppend(&store.AuditEvent{
		ID: fmt.Sprintf("evt_%d", s.now().UnixNano()), Timestamp: s.now(),
		TenantID: a.TenantID, Actor: actor, Subject: a.UserID, GrantID: a.GrantID,
		PermissionSet: permissionSet, Approver: approver,
		Action: action, Tool: a.Tool, Destination: a.Destination,
		Arguments: store.RedactArguments(a.Arguments),
		Decision:  decision, Detail: detail,
	})
}

var (
	ErrNotFound        = errors.New("approval_not_found")
	ErrNotPending      = errors.New("approval_not_pending")
	ErrExpired         = errors.New("approval_expired")
	ErrSelfApproval    = errors.New("approver may not approve a call made on their own behalf")
	ErrAlreadyVoted    = errors.New("approver has already voted on this approval")
	ErrNotApproved     = errors.New("approval_not_approved")
	ErrConsumed        = errors.New("approval_already_consumed")
	ErrBindingMismatch = errors.New("approval does not match this call")
)

// CreateRequest is the data needed to open a pending approval.
type CreateRequest struct {
	ID             string // optional; generated when empty
	TenantID       string
	TeamID         string
	AgentID        string
	UserID         string
	GrantID        string
	SessionID      string
	Tool           string
	Destination    string
	Arguments      map[string]any // redacted on store
	SessionHistory string
	Reason         string
	ExpiresIn      time.Duration // 0 = DefaultExpiry
}

func (s *Service) Create(req CreateRequest) (*store.Approval, error) {
	if req.TenantID == "" || req.GrantID == "" || req.Tool == "" {
		return nil, errors.New("approval requires tenant_id, grant_id and tool")
	}
	ttl := req.ExpiresIn
	if ttl <= 0 {
		ttl = DefaultExpiry
	}
	class, critical := policy.ActionClass(req.Tool)
	needed := 1
	if policy.SecondApproverRequired(s.policiesFor(req.TenantID), critical) {
		needed = 2
	}
	now := s.now()
	a := &store.Approval{
		ID:              req.ID,
		TenantID:        req.TenantID,
		TeamID:          req.TeamID,
		AgentID:         req.AgentID,
		UserID:          req.UserID,
		GrantID:         req.GrantID,
		SessionID:       req.SessionID,
		Tool:            req.Tool,
		ActionClass:     class,
		Destination:     req.Destination,
		Arguments:       RedactArguments(req.Arguments),
		SessionHistory:  req.SessionHistory,
		Reason:          req.Reason,
		Status:          store.ApprovalPending,
		ApprovalsNeeded: needed,
		RequestedAt:     now,
		ExpiresAt:       now.Add(ttl),
	}
	if a.ID == "" {
		a.ID = fmt.Sprintf("apr_%d", now.UnixNano())
	}
	if err := s.DB.PutApproval(a); err != nil {
		return nil, err
	}
	s.audit(a, a.AgentID, "approval_requested", "pending",
		fmt.Sprintf("tool=%s class=%s destination=%s approvals_needed=%d expires=%s", a.Tool, class, a.Destination, needed, a.ExpiresAt.Format(time.RFC3339)))
	return a, nil
}

// Get returns an approval, applying lazy expiry first.
func (s *Service) Get(id string) (*store.Approval, bool) {
	a, ok := s.DB.Approval(id)
	if !ok {
		return nil, false
	}
	s.expireStale(a)
	return a, true
}

// List returns approvals for a tenant ("" = all), newest requested
// first, applying lazy expiry.
func (s *Service) List(tenantID string) []*store.Approval {
	out := s.DB.ListApprovals(tenantID)
	for _, a := range out {
		s.expireStale(a)
	}
	// ListApprovals is sorted by ID; sort by RequestedAt desc for the inbox.
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if out[j].RequestedAt.After(out[i].RequestedAt) {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

// expireStale marks a pending or approved approval expired once its
// deadline has passed, and audits the expiry. It is called on every
// read, decide and resume, so expiry never depends on a background
// sweeper. An approved approval that is never resumed still expires:
// the human's decision does not outlive the window they were shown.
func (s *Service) expireStale(a *store.Approval) bool {
	if a == nil || (a.Status != store.ApprovalPending && a.Status != store.ApprovalApproved) {
		return false
	}
	if !s.now().After(a.ExpiresAt) {
		return false
	}
	a.Status = store.ApprovalExpired
	a.DecidedAt = s.now()
	_ = s.DB.PutApproval(a)
	s.audit(a, "system", "approval_expired", "deny", "approval expired without a decision")
	return true
}

// Approve records one approver's vote. When the required number of
// DISTINCT approvers has approved, the approval becomes approved;
// otherwise it stays pending awaiting the second approver.
func (s *Service) Approve(id string, approver *store.User) (*store.Approval, error) {
	a, ok := s.DB.Approval(id)
	if !ok {
		return nil, ErrNotFound
	}
	if approver == nil {
		return nil, errors.New("approver required")
	}
	if approver.TenantID != a.TenantID {
		return nil, errors.New("approver is in another tenant")
	}
	if s.expireStale(a) {
		return nil, ErrExpired
	}
	if a.Status == store.ApprovalExpired {
		return nil, ErrExpired
	}
	if a.Status != store.ApprovalPending {
		return nil, ErrNotPending
	}
	if approver.ID == a.UserID {
		return nil, ErrSelfApproval
	}
	for _, d := range a.Decisions {
		if d.ApproverID == approver.ID {
			return nil, ErrAlreadyVoted
		}
	}
	a.Decisions = append(a.Decisions, store.ApprovalDecision{
		ApproverID: approver.ID, ApproverEmail: approver.Email,
		Decision: "approved", DecidedAt: s.now(),
	})
	approved := 0
	for _, d := range a.Decisions {
		if d.Decision == "approved" {
			approved++
		}
	}
	if approved >= a.ApprovalsNeeded {
		a.Status = store.ApprovalApproved
		a.DecidedAt = s.now()
	}
	if err := s.DB.PutApproval(a); err != nil {
		return nil, err
	}
	s.audit(a, approver.Email, "approval_approved", "allow",
		fmt.Sprintf("approver=%s (%d of %d approvals)", approver.Email, approved, a.ApprovalsNeeded))
	return a, nil
}

// Deny ends the approval immediately, even if a second approver was
// still needed. One denial is enough.
func (s *Service) Deny(id string, approver *store.User, reason string) (*store.Approval, error) {
	a, ok := s.DB.Approval(id)
	if !ok {
		return nil, ErrNotFound
	}
	if approver == nil {
		return nil, errors.New("approver required")
	}
	if approver.TenantID != a.TenantID {
		return nil, errors.New("approver is in another tenant")
	}
	if s.expireStale(a) {
		return nil, ErrExpired
	}
	if a.Status == store.ApprovalExpired {
		return nil, ErrExpired
	}
	if a.Status != store.ApprovalPending {
		return nil, ErrNotPending
	}
	if approver.ID == a.UserID {
		return nil, ErrSelfApproval
	}
	a.Decisions = append(a.Decisions, store.ApprovalDecision{
		ApproverID: approver.ID, ApproverEmail: approver.Email,
		Decision: "denied", DecidedAt: s.now(), Reason: reason,
	})
	a.Status = store.ApprovalDenied
	a.DecidedAt = s.now()
	if err := s.DB.PutApproval(a); err != nil {
		return nil, err
	}
	s.audit(a, approver.Email, "approval_denied", "deny",
		fmt.Sprintf("approver=%s reason=%s", approver.Email, reason))
	return a, nil
}

// ResumeCall is the call a resumed exchange must match, field for
// field, for an approved approval to release it.
type ResumeCall struct {
	AgentID   string
	GrantID   string
	SessionID string
	Tool      string
	Audience  string
}

// ValidateForResume checks an approval can release this exact call.
// It does NOT consume the approval — the caller consumes it only
// after the resumed exchange has minted successfully.
func (s *Service) ValidateForResume(id string, call ResumeCall) (*store.Approval, error) {
	a, ok := s.DB.Approval(id)
	if !ok {
		return nil, ErrNotFound
	}
	if s.expireStale(a) {
		return nil, ErrExpired
	}
	switch a.Status {
	case store.ApprovalConsumed:
		return nil, ErrConsumed
	case store.ApprovalApproved:
		// ok
	default:
		return nil, ErrNotApproved
	}
	if a.AgentID != call.AgentID || a.GrantID != call.GrantID ||
		a.SessionID != call.SessionID || a.Tool != call.Tool ||
		a.Destination != call.Audience {
		return nil, ErrBindingMismatch
	}
	return a, nil
}

// Consume marks an approved approval consumed after exactly one
// successful resumed exchange.
func (s *Service) Consume(a *store.Approval) error {
	if a.Status != store.ApprovalApproved {
		return ErrNotApproved
	}
	a.Status = store.ApprovalConsumed
	a.ConsumedAt = s.now()
	if err := s.DB.PutApproval(a); err != nil {
		return err
	}
	s.audit(a, a.AgentID, "approval_consumed", "allow", "resumed call completed; approval consumed (single use)")
	return nil
}

// RedactArguments deep-copies arguments, replacing any value whose
// key looks like a secret with "[redacted]". The approval record is
// human-readable in the UI and the audit log, so no credential
// material may ever be stored in it.
func RedactArguments(args map[string]any) map[string]any {
	if args == nil {
		return nil
	}
	out := make(map[string]any, len(args))
	for k, v := range args {
		out[k] = redactValue(k, v, 0)
	}
	return out
}

var secretKeySubstrings = []string{
	"token", "secret", "password", "api_key", "apikey", "authorization",
	"refresh", "code", "client_secret", "bearer", "credential", "private_key",
}

func redactValue(key string, v any, depth int) any {
	lk := strings.ToLower(key)
	for _, sub := range secretKeySubstrings {
		if strings.Contains(lk, sub) {
			return "[redacted]"
		}
	}
	if depth > 4 {
		return "[redacted: too deep]"
	}
	switch t := v.(type) {
	case map[string]any:
		m := make(map[string]any, len(t))
		for k, vv := range t {
			m[k] = redactValue(k, vv, depth+1)
		}
		return m
	case []any:
		out := make([]any, len(t))
		for i, vv := range t {
			out[i] = redactValue(key, vv, depth+1)
		}
		return out
	default:
		return v
	}
}
