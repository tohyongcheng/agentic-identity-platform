package api

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/tohyongcheng/agentic-identity-platform/internal/scim"
)

func scimBearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if strings.HasPrefix(h, "Bearer ") {
		return strings.TrimPrefix(h, "Bearer ")
	}
	return ""
}

func writeSCIMError(w http.ResponseWriter, status int, scimType, detail string) {
	writeJSON(w, status, map[string]any{
		"schemas":  []string{"urn:ietf:params:scim:api:messages:2.0:Error"},
		"status":   status,
		"scimType": scimType,
		"detail":   detail,
	})
}

func scimErrStatus(err error) int {
	switch {
	case err == scim.ErrUnauthorized:
		return 401
	case err == scim.ErrNotFound:
		return 404
	case err == scim.ErrConflict:
		return 409
	default:
		return 400
	}
}

// scimService returns the SCIM service, or nil when SCIM is not
// configured (no token). Handlers return 503 in that case — an
// honest "not configured", never a fake 501 success or a silent no-op.
func (s *Server) scimService() *scim.Service { return s.SCIM }

func (s *Server) SCIMServiceProviderConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, scim.ServiceProviderConfig())
}

func (s *Server) SCIMUsers(w http.ResponseWriter, r *http.Request) {
	svc := s.scimService()
	if svc == nil {
		writeSCIMError(w, 503, "invalidValue", "SCIM not configured (set AIP_SCIM_TOKEN and AIP_SCIM_TENANT_ID)")
		return
	}
	token := scimBearer(r)
	switch r.Method {
	case http.MethodGet:
		users, err := svc.ListUsers(token, r.URL.Query().Get("filter"))
		if err != nil {
			writeSCIMError(w, scimErrStatus(err), "invalidValue", err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{
			"schemas":      []string{"urn:ietf:params:scim:api:messages:2.0:ListResponse"},
			"totalResults": len(users), "startIndex": 1, "itemsPerPage": len(users),
			"Resources": users,
		})
	case http.MethodPost:
		var req scim.CreateUserRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeSCIMError(w, 400, "invalidValue", "invalid JSON body")
			return
		}
		res, err := svc.CreateUser(token, req)
		if err != nil {
			writeSCIMError(w, scimErrStatus(err), "invalidValue", err.Error())
			return
		}
		writeJSON(w, 201, res)
	default:
		writeSCIMError(w, 405, "invalidValue", "method not allowed")
	}
}

func (s *Server) SCIMUserByID(w http.ResponseWriter, r *http.Request) {
	svc := s.scimService()
	if svc == nil {
		writeSCIMError(w, 503, "invalidValue", "SCIM not configured (set AIP_SCIM_TOKEN and AIP_SCIM_TENANT_ID)")
		return
	}
	token := scimBearer(r)
	id := strings.TrimPrefix(r.URL.Path, "/scim/v2/Users/")
	id = strings.TrimSuffix(id, "/")
	if id == "" {
		writeSCIMError(w, 400, "invalidValue", "user id required")
		return
	}
	switch r.Method {
	case http.MethodGet:
		res, err := svc.GetUser(token, id)
		if err != nil {
			writeSCIMError(w, scimErrStatus(err), "invalidValue", err.Error())
			return
		}
		writeJSON(w, 200, res)
	case http.MethodPut:
		// PUT = full replace: apply the provided fields as replaces.
		var req scim.CreateUserRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeSCIMError(w, 400, "invalidValue", "invalid JSON body")
			return
		}
		var ops []scim.PatchOperation
		if req.UserName != "" {
			ops = append(ops, scim.PatchOperation{Op: "replace", Path: "userName", Value: req.UserName})
		}
		if req.Name.GivenName != "" {
			ops = append(ops, scim.PatchOperation{Op: "replace", Path: "name.givenName", Value: req.Name.GivenName})
		}
		if req.Name.FamilyName != "" {
			ops = append(ops, scim.PatchOperation{Op: "replace", Path: "name.familyName", Value: req.Name.FamilyName})
		}
		if req.Active != nil {
			ops = append(ops, scim.PatchOperation{Op: "replace", Path: "active", Value: *req.Active})
		}
		if req.Role != "" {
			ops = append(ops, scim.PatchOperation{Op: "replace", Path: "role", Value: req.Role})
		}
		for _, g := range req.Groups {
			ops = append(ops, scim.PatchOperation{Op: "replace", Path: "groups", Value: g})
		}
		res, err := svc.PatchUser(token, id, ops)
		if err != nil {
			writeSCIMError(w, scimErrStatus(err), "invalidValue", err.Error())
			return
		}
		writeJSON(w, 200, res)
	case http.MethodPatch:
		var body struct {
			Operations []scim.PatchOperation `json:"Operations"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeSCIMError(w, 400, "invalidValue", "invalid JSON body")
			return
		}
		res, err := svc.PatchUser(token, id, body.Operations)
		if err != nil {
			writeSCIMError(w, scimErrStatus(err), "invalidValue", err.Error())
			return
		}
		writeJSON(w, 200, res)
	case http.MethodDelete:
		if err := svc.DeleteUser(token, id); err != nil {
			writeSCIMError(w, scimErrStatus(err), "invalidValue", err.Error())
			return
		}
		w.WriteHeader(204)
	default:
		writeSCIMError(w, 405, "invalidValue", "method not allowed")
	}
}

func (s *Server) SCIMGroups(w http.ResponseWriter, r *http.Request) {
	svc := s.scimService()
	if svc == nil {
		writeSCIMError(w, 503, "invalidValue", "SCIM not configured (set AIP_SCIM_TOKEN and AIP_SCIM_TENANT_ID)")
		return
	}
	token := scimBearer(r)
	switch r.Method {
	case http.MethodGet:
		groups, err := svc.ListGroups(token)
		if err != nil {
			writeSCIMError(w, scimErrStatus(err), "invalidValue", err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{
			"schemas":      []string{"urn:ietf:params:scim:api:messages:2.0:ListResponse"},
			"totalResults": len(groups), "startIndex": 1, "itemsPerPage": len(groups),
			"Resources": groups,
		})
	case http.MethodPost:
		var body struct {
			DisplayName string `json:"displayName"`
			Members     []struct {
				Value string `json:"value"`
			} `json:"members"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeSCIMError(w, 400, "invalidValue", "invalid JSON body")
			return
		}
		var memberIDs []string
		for _, m := range body.Members {
			memberIDs = append(memberIDs, m.Value)
		}
		res, err := svc.CreateGroup(token, body.DisplayName, memberIDs)
		if err != nil {
			writeSCIMError(w, scimErrStatus(err), "invalidValue", err.Error())
			return
		}
		writeJSON(w, 201, res)
	default:
		writeSCIMError(w, 405, "invalidValue", "method not allowed")
	}
}
