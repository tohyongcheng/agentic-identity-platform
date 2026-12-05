// Step-up approval endpoints (v0.4a, spec §7).
//
// POST /v1/approvals — open an approval manually (the normal path is
// automatic: a PDP step-up during POST /v1/exchange or
// POST /v1/gateway/call creates one and returns 202 with its ID).
// GET /v1/approvals — approval inbox, role-scoped.
// GET /v1/approvals/{id}
// POST /v1/approvals/{id}/approve — one approver's vote; critical
// actions need two distinct approvers unless a policy opts out.
// POST /v1/approvals/{id}/deny — one denial ends the approval.
package api

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/approvals"
	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
)

func (s *Server) approvalsSvc() *approvals.Service {
	return &approvals.Service{DB: s.DB, Policies: s.policiesFor}
}

// canViewApproval reports whether u may see this approval: same
// tenant, and either an admin/secops/auditor role, the team admin of
// the approval's team, or the user the agent acts for.
func canViewApproval(u *store.User, a *store.Approval) bool {
	if u == nil || a == nil || u.TenantID != a.TenantID {
		return false
	}
	switch u.Role {
	case store.RoleTenantAdmin, store.RoleSecOps, store.RoleAuditor:
		return true
	case store.RoleTeamAdmin:
		return a.TeamID == "" || a.TeamID == u.TeamID
	default:
		return a.UserID == u.ID
	}
}

func (s *Server) createApproval(w http.ResponseWriter, r *http.Request) {
	u := s.requireAuth(w, r)
	if u == nil {
		return
	}
	var body struct {
		GrantID          string         `json:"grant_id"`
		SessionID        string         `json:"session_id"`
		Tool             string         `json:"tool"`
		Audience         string         `json:"audience"`
		Arguments        map[string]any `json:"arguments"`
		ExpiresInMinutes int            `json:"expires_in_minutes"`
	}
	if err := s.decode(r, &body); err != nil || body.GrantID == "" || body.Tool == "" {
		writeErr(w, 400, "bad_request", "grant_id and tool required")
		return
	}
	grant, ok := s.DB.Grant(body.GrantID)
	if !ok {
		writeErr(w, 404, "grant_not_found", "grant not found")
		return
	}
	if grant.TenantID != u.TenantID {
		writeErr(w, 403, "forbidden", "grant is in another tenant")
		return
	}
	teamID := ""
	if a, ok := s.DB.Agent(grant.AgentID); ok {
		teamID = a.TeamID
	}
	ttl := time.Duration(body.ExpiresInMinutes) * time.Minute
	apr, err := s.approvalsSvc().Create(approvals.CreateRequest{
		TenantID: grant.TenantID, TeamID: teamID, AgentID: grant.AgentID,
		UserID: grant.UserID, GrantID: grant.ID, SessionID: body.SessionID,
		Tool: body.Tool, Destination: body.Audience, Arguments: body.Arguments,
		Reason: "manually requested approval", ExpiresIn: ttl,
	})
	if err != nil {
		writeErr(w, 400, "bad_request", err.Error())
		return
	}
	s.audit(u, u.TenantID, "approval_requested", "pending", "approval "+apr.ID+" for tool "+apr.Tool)
	writeJSON(w, 201, apr)
}

func (s *Server) listApprovals(w http.ResponseWriter, r *http.Request) {
	u := s.requireAuth(w, r)
	if u == nil {
		return
	}
	status := r.URL.Query().Get("status")
	grantID := r.URL.Query().Get("grant_id")
	var out []*store.Approval
	for _, a := range s.approvalsSvc().List(u.TenantID) {
		if !canViewApproval(u, a) {
			continue
		}
		if status != "" && string(a.Status) != status {
			continue
		}
		if grantID != "" && a.GrantID != grantID {
			continue
		}
		out = append(out, a)
	}
	if out == nil {
		out = []*store.Approval{}
	}
	writeJSON(w, 200, map[string]any{"approvals": out})
}

func (s *Server) approvalIDFromPath(r *http.Request) string {
	// /v1/approvals/{id} or /v1/approvals/{id}/approve|deny
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) < 3 {
		return ""
	}
	return parts[2]
}

func (s *Server) getApproval(w http.ResponseWriter, r *http.Request) {
	u := s.requireAuth(w, r)
	if u == nil {
		return
	}
	a, ok := s.approvalsSvc().Get(s.approvalIDFromPath(r))
	if !ok {
		writeErr(w, 404, "approval_not_found", "no such approval")
		return
	}
	if !canViewApproval(u, a) {
		writeErr(w, 403, "forbidden", "approval is in another tenant or not yours to view")
		return
	}
	writeJSON(w, 200, a)
}

// decideApproval handles approve/deny with the shared guards: the
// caller must be an approver role in the approval's tenant, and a
// team admin may only decide approvals for their own team.
func (s *Server) decideApproval(w http.ResponseWriter, r *http.Request, approve bool) {
	u := s.requireRole(w, r, store.RoleTenantAdmin, store.RoleSecOps, store.RoleTeamAdmin)
	if u == nil {
		return
	}
	id := s.approvalIDFromPath(r)
	a, ok := s.DB.Approval(id)
	if !ok {
		writeErr(w, 404, "approval_not_found", "no such approval")
		return
	}
	if a.TenantID != u.TenantID {
		writeErr(w, 403, "forbidden", "approval is in another tenant")
		return
	}
	if u.Role == store.RoleTeamAdmin && a.TeamID != "" && a.TeamID != u.TeamID {
		writeErr(w, 403, "forbidden", "approval is for another team")
		return
	}
	var reason string
	if !approve {
		var body struct {
			Reason string `json:"reason"`
		}
		_ = s.decode(r, &body)
		reason = body.Reason
	}
	svc := s.approvalsSvc()
	var (
		updated *store.Approval
		err     error
	)
	if approve {
		updated, err = svc.Approve(id, u)
	} else {
		updated, err = svc.Deny(id, u, reason)
	}
	if err != nil {
		switch {
		case errors.Is(err, approvals.ErrNotFound):
			writeErr(w, 404, "approval_not_found", err.Error())
		case errors.Is(err, approvals.ErrExpired):
			writeErr(w, 410, "approval_expired", err.Error())
		case errors.Is(err, approvals.ErrNotPending):
			writeErr(w, 409, "approval_not_pending", "approval is "+string(a.Status))
		case errors.Is(err, approvals.ErrSelfApproval):
			writeErr(w, 403, "self_approval_forbidden", err.Error())
		case errors.Is(err, approvals.ErrAlreadyVoted):
			writeErr(w, 409, "already_voted", err.Error())
		default:
			writeErr(w, 400, "bad_request", err.Error())
		}
		return
	}
	verb := "approved"
	if !approve {
		verb = "denied"
	}
	s.audit(u, u.TenantID, "approval_"+verb, "allow", "approval "+id+" "+verb+" by "+u.Email)
	writeJSON(w, 200, updated)
}
