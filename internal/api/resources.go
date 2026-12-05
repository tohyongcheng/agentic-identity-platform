package api

import (
	"net/http"
	"sort"
	"strings"

	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
)

// New v1.0 resources (spec §13). These are read-only, tenant-scoped
// and cursor-paginated. Three of them are derived views over data the
// platform already holds — they are labelled as such so nobody
// mistakes them for a separate registry:
//   - /v1/revocations: audit events with action "revoke".
//   - /v1/permission-sets: distinct permission sets from grants.
//   - /v1/policy-tools: distinct tools named in policies (allowed / denied /
//     high-impact), with the policy that names them. This is NOT the
//     signed tool registry (v0.5b adds description hashes); it is a
//     visibility view so operators can see what the PDP knows.
//   - /v1/sessions: the session records themselves (stored, not derived).

func (s *Server) listSessions(w http.ResponseWriter, r *http.Request) {
	u := s.requireAuth(w, r)
	if u == nil {
		return
	}
	p := parsePage(r)
	sessions, next := paginate(s.DB.ListSessions(u.TenantID), func(x *store.Session) string { return x.ID }, p)
	writeJSON(w, 200, map[string]any{"sessions": sessions, "next_cursor": next})
}

func (s *Server) getSession(w http.ResponseWriter, r *http.Request) {
	u := s.requireAuth(w, r)
	if u == nil {
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/v1/sessions/")
	if id == "" || strings.Contains(id, "/") {
		writeErr(w, 400, "bad_request", "session id required")
		return
	}
	sess, ok := s.DB.Session(id)
	if !ok || sess.TenantID != u.TenantID {
		writeErr(w, 404, "session_not_found", "no such session in your tenant")
		return
	}
	writeJSON(w, 200, sess)
}

func (s *Server) listRevocations(w http.ResponseWriter, r *http.Request) {
	u := s.requireAuth(w, r)
	if u == nil {
		return
	}
	var revs []*store.AuditEvent
	for _, e := range s.DB.AuditList(u.TenantID, 1000) {
		if e.Action == "revoke" || e.Action == "secret_revoke_all" {
			revs = append(revs, e)
		}
	}
	// AuditList is newest-first; revocations are presented oldest-first
	// (chronological) for a revocation log, then paginated by ID.
	sort.Slice(revs, func(i, j int) bool { return revs[i].Timestamp.Before(revs[j].Timestamp) })
	p := parsePage(r)
	page, next := paginate(revs, func(e *store.AuditEvent) string { return e.ID }, p)
	writeJSON(w, 200, map[string]any{"revocations": page, "next_cursor": next})
}

type permissionSetView struct {
	Name        string   `json:"name"`
	Permissions []string `json:"permissions"`
	Services    []string `json:"services"`
	GrantCount  int      `json:"grant_count"`
}

func (s *Server) listPermissionSets(w http.ResponseWriter, r *http.Request) {
	u := s.requireAuth(w, r)
	if u == nil {
		return
	}
	byName := map[string]*permissionSetView{}
	var names []string
	for _, g := range s.DB.ListGrants(u.TenantID) {
		if u.Role == store.RoleUser && g.UserID != u.ID {
			continue
		}
		v, ok := byName[g.PermissionSet]
		if !ok {
			v = &permissionSetView{Name: g.PermissionSet, Permissions: g.Permissions, Services: g.Services}
			byName[g.PermissionSet] = v
			names = append(names, g.PermissionSet)
		}
		v.GrantCount++
	}
	sort.Strings(names)
	var out []*permissionSetView
	for _, n := range names {
		out = append(out, byName[n])
	}
	p := parsePage(r)
	page, next := paginate(out, func(v *permissionSetView) string { return v.Name }, p)
	writeJSON(w, 200, map[string]any{"permission_sets": page, "next_cursor": next})
}

type toolView struct {
	Name     string `json:"name"`
	Status   string `json:"status"` // allowed | denied | high_impact
	PolicyID string `json:"policy_id"`
	Policy   string `json:"policy_name"`
}

func (s *Server) listPolicyTools(w http.ResponseWriter, r *http.Request) {
	u := s.requireAuth(w, r)
	if u == nil {
		return
	}
	seen := map[string]bool{}
	var out []*toolView
	add := func(name, status string, pol *store.Policy) {
		key := name + "|" + status + "|" + pol.ID
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, &toolView{Name: name, Status: status, PolicyID: pol.ID, Policy: pol.Name})
	}
	for _, pol := range s.policiesFor(u.TenantID) {
		for _, t := range pol.AllowedTools {
			add(t, "allowed", pol)
		}
		for _, t := range pol.DeniedTools {
			add(t, "denied", pol)
		}
		for _, t := range pol.HighImpactTools {
			add(t, "high_impact", pol)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].PolicyID < out[j].PolicyID
	})
	p := parsePage(r)
	page, next := paginate(out, func(v *toolView) string { return v.Name + "|" + v.PolicyID }, p)
	writeJSON(w, 200, map[string]any{"tools": page, "next_cursor": next, "note": "derived view over policies, not the signed tool registry (see docs/tool-registry.md)"})
}
