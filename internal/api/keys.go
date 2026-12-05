package api

import (
	"net/http"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
)

// rotateKeys rotates a DEK or the master key without a restart
// (spec §8A, v0.4e). Tenant Admin / SecOps only, tenant-scoped.
//
// POST /v1/keys/rotate
//
//	{"tenant_id": "...", "team_id": "...", "kind": "team-dek"}
//	→ {"key_id": "...", "version": 2}
//	{"tenant_id": "...", "kind": "master", "new_master_key": "<64 hex>"}
//	→ {"key_id": "local-kms-v2"}
//
// Old DEK versions stay decryptable until their ciphertexts' leases
// expire; new values seal under the new version. Master rotation
// re-wraps every DEK under the new master key.
func (s *Server) rotateKeys(w http.ResponseWriter, r *http.Request) {
	u := s.requireRole(w, r, store.RoleTenantAdmin, store.RoleSecOps)
	if u == nil {
		return
	}
	var body struct {
		TenantID     string `json:"tenant_id"`
		TeamID       string `json:"team_id,omitempty"`
		Kind         string `json:"kind"` // team-dek | master
		NewMasterKey string `json:"new_master_key,omitempty"`
	}
	if err := s.decode(r, &body); err != nil || body.TenantID == "" {
		writeErr(w, 400, "bad_request", "tenant_id and kind required")
		return
	}
	if body.TenantID != u.TenantID && u.Role != store.RoleSecOps {
		writeErr(w, 403, "forbidden", "not your tenant")
		return
	}
	switch body.Kind {
	case "team-dek":
		ver, err := s.Vault.RotateTeamDEK(body.TenantID, body.TeamID)
		if err != nil {
			writeErr(w, 500, "vault_failed", err.Error())
			return
		}
		s.audit(u, body.TenantID, "key_rotate", "allow", "team-dek team="+body.TeamID)
		writeJSON(w, 200, map[string]any{"key_id": s.Vault.DEKKeyID(body.TenantID, body.TeamID), "version": ver, "rotated_at": time.Now()})
	case "master":
		// The new master key is never logged or returned.
		if body.NewMasterKey == "" {
			writeErr(w, 400, "bad_request", "new_master_key required")
			return
		}
		if err := s.Vault.RotateMasterKey(body.NewMasterKey); err != nil {
			writeErr(w, 400, "bad_request", err.Error())
			return
		}
		s.audit(u, body.TenantID, "key_rotate", "allow", "master")
		writeJSON(w, 200, map[string]any{"key_id": s.Vault.KeyID(), "rotated_at": time.Now()})
	default:
		writeErr(w, 400, "bad_request", "kind must be team-dek or master")
	}
}

// shredKeys crypto-shreds a team's or a tenant's DEKs (spec §8A,
// v0.4e): the keys are deleted, so every ciphertext sealed under
// them becomes permanently undecryptable. This is the off-boarding
// step. Tenant Admin / SecOps only, tenant-scoped, audited.
//
// POST /v1/keys/shred
//
//	{"tenant_id": "...", "team_id": "...", "scope": "team"}
//	{"tenant_id": "...", "scope": "tenant"}
func (s *Server) shredKeys(w http.ResponseWriter, r *http.Request) {
	u := s.requireRole(w, r, store.RoleTenantAdmin, store.RoleSecOps)
	if u == nil {
		return
	}
	var body struct {
		TenantID string `json:"tenant_id"`
		TeamID   string `json:"team_id,omitempty"`
		Scope    string `json:"scope"` // team | tenant
	}
	if err := s.decode(r, &body); err != nil || body.TenantID == "" {
		writeErr(w, 400, "bad_request", "tenant_id and scope required")
		return
	}
	if body.TenantID != u.TenantID && u.Role != store.RoleSecOps {
		writeErr(w, 403, "forbidden", "not your tenant")
		return
	}
	var n int
	switch body.Scope {
	case "team":
		n = s.Vault.ShredTeamKeys(body.TenantID, body.TeamID)
		s.audit(u, body.TenantID, "key_shred", "allow", "team="+body.TeamID)
	case "tenant":
		n = s.Vault.ShredTenantKeys(body.TenantID)
		s.audit(u, body.TenantID, "key_shred", "allow", "tenant")
	default:
		writeErr(w, 400, "bad_request", "scope must be team or tenant")
		return
	}
	writeJSON(w, 200, map[string]any{"shredded_dek_versions": n})
}
