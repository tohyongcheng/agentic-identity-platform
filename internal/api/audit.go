package api

import (
	"net/http"
	"sort"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/audit"
	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
)

// AuditVerify verifies a tenant's hash chain (spec §11, v0.4c).
// GET /v1/audit/verify?tenant_id=… — tenant_id "" verifies every
// tenant (admin/auditor only). A tampered, reordered or dropped
// event answers 409 with verified:false and the broken link named.
func (s *Server) AuditVerify(w http.ResponseWriter, r *http.Request) {
	u := s.requireAuth(w, r)
	if u == nil {
		return
	}
	tenantID := r.URL.Query().Get("tenant_id")
	if u.Role != store.RoleTenantAdmin && u.Role != store.RoleSecOps && u.Role != store.RoleAuditor {
		tenantID = u.TenantID // non-admins may only verify their own tenant
	}
	head, count, err := s.DB.AuditVerify(tenantID)
	if err != nil {
		writeJSON(w, 409, map[string]any{"verified": false, "tenant_id": tenantID, "head": head, "count": count, "error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"verified": true, "tenant_id": tenantID, "head": head, "count": count})
}

// AuditPrune applies a tenant's retention schedule (spec §11).
// POST /v1/audit/prune {tenant_id, before?, retention_days?} —
// Tenant Admin / SecOps only. retention_days, when given, is stored
// as the tenant's schedule and prunes everything older than now -
// days (platform default 90). Pruning keeps the retention anchor,
// so the remaining chain still verifies.
func (s *Server) AuditPrune(w http.ResponseWriter, r *http.Request) {
	u := s.requireRole(w, r, store.RoleTenantAdmin, store.RoleSecOps)
	if u == nil {
		return
	}
	var body struct {
		TenantID      string `json:"tenant_id"`
		Before        string `json:"before"` // RFC3339, optional
		RetentionDays int    `json:"retention_days"`
	}
	if err := s.decode(r, &body); err != nil || body.TenantID == "" {
		writeErr(w, 400, "bad_request", "tenant_id required")
		return
	}
	before := time.Now()
	if body.RetentionDays > 0 {
		before = time.Now().AddDate(0, 0, -body.RetentionDays)
		if t, ok := s.DB.Tenant(body.TenantID); ok {
			t.AuditRetentionDays = body.RetentionDays
			_ = s.DB.PutTenant(t)
		}
	} else if body.Before != "" {
		t, err := time.Parse(time.RFC3339, body.Before)
		if err != nil {
			writeErr(w, 400, "bad_request", "before must be RFC3339")
			return
		}
		before = t
	} else {
		days := store.DefaultAuditRetentionDays
		if t, ok := s.DB.Tenant(body.TenantID); ok && t.AuditRetentionDays > 0 {
			days = t.AuditRetentionDays
		}
		before = time.Now().AddDate(0, 0, -days)
	}
	n, err := s.DB.AuditPrune(body.TenantID, before)
	if err != nil {
		writeErr(w, 500, "prune_failed", err.Error())
		return
	}
	s.audit(u, body.TenantID, "audit_prune", "allow", "pruned audit events")
	writeJSON(w, 200, map[string]any{"tenant_id": body.TenantID, "pruned": n, "before": before.Format(time.RFC3339)})
}

// AuditExportNow re-exports chained audit events to the configured
// SIEM sink(s) (spec §11). POST /v1/audit/export-now
// {tenant_id?, limit?} — Tenant Admin / SecOps only. This is the
// recovery path after a sink outage: the local chain is the source
// of truth and event IDs are stable, so a SIEM that dedupes by
// event ID cannot double-count.
func (s *Server) AuditExportNow(w http.ResponseWriter, r *http.Request) {
	u := s.requireRole(w, r, store.RoleTenantAdmin, store.RoleSecOps)
	if u == nil {
		return
	}
	if s.SIEMExporter == nil {
		writeErr(w, 503, "siem_not_configured", "no SIEM sink configured (set AIP_SIEM_FILE or AIP_SIEM_WEBHOOK_URL)")
		return
	}
	var body struct {
		TenantID string `json:"tenant_id"`
		Limit    int    `json:"limit"`
	}
	_ = s.decode(r, &body)
	limit := body.Limit
	if limit <= 0 {
		limit = 1000
	}
	events := s.DB.AuditList(body.TenantID, limit)
	sort.Slice(events, func(i, j int) bool { return events[i].Seq < events[j].Seq })
	n, err := audit.ExportNow(events, s.SIEMExporter)
	if err != nil {
		writeJSON(w, 502, map[string]any{"exported": n, "error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"exported": n})
}
