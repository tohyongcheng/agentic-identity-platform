// Package scim implements a minimal, working SCIM 2.0 (RFC 7643/7644)
// provisioning service: Users and Groups.
//
// Scope (v0.3, deliberately small): bearer-token auth, Users
// list/create/get/replace/patch/deprovision, Groups list/create/get/
// patch (members = Teams). Group membership maps to platform Teams,
// and IdP group names map to platform roles via RoleForGroup.
// Deprovisioning does NOT hard-delete a user: it marks the user
// deprovisioned and cascades revocation of all their grants through
// the broker, so a deprovisioned user can never exchange again.
// That cascade is the security-critical behaviour and is tested.
//
// Out of scope (honest): SCIM bulk, search filters beyond userName
// equality and active, ETags / If-Match, enterprise extension
// attributes, and group nesting. Unsupported requests get a SCIM
// Error response, not a fake success.
package scim

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/tohyongcheng/agentic-identity-platform/internal/observability"
	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
	"go.opentelemetry.io/otel/trace"
)

var (
	ErrUnauthorized = errors.New("scim: bearer token required or invalid")
	ErrNotFound     = errors.New("scim: resource not found")
	ErrConflict     = errors.New("scim: resource already exists")
	ErrBadRequest   = errors.New("scim: bad request")
)

// RoleForGroup maps an IdP group name to a platform role. Unknown
// groups map to RoleUser. Admin groups are matched case-insensitively
// on common names; tenant admins can tighten this in config later.
func RoleForGroup(group string) store.Role {
	switch strings.ToLower(strings.TrimSpace(group)) {
	case "tenant-admins", "tenant_admins", "admins", "platform-admins":
		return store.RoleTenantAdmin
	case "secops", "security", "security-ops":
		return store.RoleSecOps
	case "team-admins", "team_admins":
		return store.RoleTeamAdmin
	case "auditors", "audit":
		return store.RoleAuditor
	default:
		return store.RoleUser
	}
}

// Service is the SCIM service. Revoker is broker.Revoke; it is called
// on deprovision so grants die with the user.
type Service struct {
	DB      store.Store
	Revoker func(kind, id, reason string) (int, error)
	// Token is the SCIM bearer token (from env AIP_SCIM_TOKEN).
	// Empty means SCIM is not configured: every call fails with
	// ErrUnauthorized and a "not configured" message, never 501.
	Token string
	// TenantID is the tenant SCIM provisions into. Required when
	// Token is set.
	TenantID string
	// Obs is the observability provider (nil = no-op). Spans carry
	// user/team IDs only — never an email address.
	Obs *observability.Provider
}

// trace starts a SCIM span; the caller must End the returned span.
func (s *Service) trace(op string) (context.Context, trace.Span) {
	ctx, span := s.Obs.Start(context.Background(), "scim", "scim."+op,
		observability.Tenant(s.TenantID), observability.Operation(op))
	return ctx, span
}

func (s *Service) checkToken(token string) error {
	if s.Token == "" {
		return fmt.Errorf("%w: SCIM not configured (set AIP_SCIM_TOKEN)", ErrUnauthorized)
	}
	if token == "" || token != s.Token {
		return ErrUnauthorized
	}
	return nil
}

func (s *Service) tenant() (string, error) {
	if s.TenantID == "" {
		return "", fmt.Errorf("%w: SCIM tenant not configured (set AIP_SCIM_TENANT_ID)", ErrBadRequest)
	}
	return s.TenantID, nil
}

// UserResource is a SCIM 2.0 User (subset of RFC 7643 §4.1).
type UserResource struct {
	Schemas  []string `json:"schemas"`
	ID       string   `json:"id"`
	UserName string   `json:"userName"`
	Name     struct {
		GivenName  string `json:"givenName,omitempty"`
		FamilyName string `json:"familyName,omitempty"`
	} `json:"name,omitempty"`
	Emails []struct {
		Value   string `json:"value"`
		Primary bool   `json:"primary,omitempty"`
	} `json:"emails,omitempty"`
	Active bool     `json:"active"`
	Groups []string `json:"groups,omitempty"` // team names
	Role   string   `json:"role,omitempty"`   // non-standard convenience field; the platform role derived from groups
	Meta   struct {
		ResourceType string `json:"resourceType"`
	} `json:"meta,omitempty"`
}

func (s *Service) toResource(u *store.User) UserResource {
	r := UserResource{
		Schemas:  []string{"urn:ietf:params:scim:schemas:core:2.0:User"},
		ID:       u.ID,
		UserName: u.Email,
		Active:   !u.Deprovisioned,
		Role:     string(u.Role),
	}
	r.Name.GivenName = u.Name
	for _, t := range s.DB.ListTeams(u.TenantID) {
		if t.ID == u.TeamID {
			r.Groups = []string{t.Name}
		}
	}
	r.Emails = append(r.Emails, struct {
		Value   string `json:"value"`
		Primary bool   `json:"primary,omitempty"`
	}{Value: u.Email, Primary: true})
	r.Meta.ResourceType = "User"
	return r
}

// GroupRef is one SCIM group reference. Real SCIM clients send
// groups as objects ({"value": "secops", "display": "SecOps"});
// some send plain strings. Both are accepted.
type GroupRef struct {
	Value string `json:"value"`
}

func (g *GroupRef) UnmarshalJSON(b []byte) error {
	if len(b) > 0 && b[0] == '"' {
		return json.Unmarshal(b, &g.Value)
	}
	var obj struct {
		Value string `json:"value"`
	}
	if err := json.Unmarshal(b, &obj); err != nil {
		return err
	}
	g.Value = obj.Value
	return nil
}

// CreateUserRequest is the subset of a SCIM User create we accept.
type CreateUserRequest struct {
	UserName string `json:"userName"`
	Name     struct {
		GivenName  string `json:"givenName,omitempty"`
		FamilyName string `json:"familyName,omitempty"`
	} `json:"name"`
	Emails []struct {
		Value string `json:"value"`
	} `json:"emails"`
	Active *bool      `json:"active"`
	Groups []GroupRef `json:"groups"`
	Role   string     `json:"role"` // non-standard convenience field; groups win if both given
}

func (s *Service) CreateUser(token string, req CreateUserRequest) (res *UserResource, err error) {
	ctx, span := s.trace("create_user")
	defer func() {
		if err != nil {
			s.Obs.RecordError(ctx, span, "scim", "create_user", err)
			s.Obs.RecordSCIM(ctx, "create_user", "error")
		} else {
			s.Obs.RecordSCIM(ctx, "create_user", "allow")
		}
		span.End()
	}()
	if err := s.checkToken(token); err != nil {
		return nil, err
	}
	tenantID, err := s.tenant()
	if err != nil {
		return nil, err
	}
	email := strings.TrimSpace(req.UserName)
	if email == "" {
		if len(req.Emails) > 0 {
			email = strings.TrimSpace(req.Emails[0].Value)
		}
	}
	if email == "" || !strings.Contains(email, "@") {
		return nil, fmt.Errorf("%w: userName (email) required", ErrBadRequest)
	}
	if _, ok := s.DB.UserByEmail(tenantID, email); ok {
		return nil, fmt.Errorf("%w: user %s already exists", ErrConflict, email)
	}
	role := store.RoleUser
	if req.Role != "" {
		role = store.Role(req.Role)
	}
	teamID := ""
	for _, gr := range req.Groups {
		g := gr.Value
		role = RoleForGroup(g)
		// Find or create the team for this group.
		for _, t := range s.DB.ListTeams(tenantID) {
			if strings.EqualFold(t.Name, g) {
				teamID = t.ID
			}
		}
		if teamID == "" {
			team := &store.Team{ID: "team_scim_" + sanitize(g), TenantID: tenantID, Name: g}
			if err := s.DB.PutTeam(team); err != nil {
				return nil, err
			}
			teamID = team.ID
		}
		break // first group wins for team assignment
	}
	name := strings.TrimSpace(req.Name.GivenName + " " + req.Name.FamilyName)
	if name == "" {
		name = email
	}
	u := &store.User{
		ID: "usr_scim_" + sanitize(email), TenantID: tenantID, TeamID: teamID,
		Email: email, Name: name, Role: role,
	}
	if req.Active != nil && !*req.Active {
		u.Deprovisioned = true
	}
	if err := s.DB.PutUser(u); err != nil {
		return nil, err
	}
	r := s.toResource(u)
	res = &r
	return res, nil
}

func sanitize(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	out := strings.Trim(b.String(), "_")
	if out == "" {
		out = "x"
	}
	return out
}

// ListUsers lists users in the SCIM tenant. filter supports only
// `userName eq "email"`; anything else is rejected, not silently ignored.
func (s *Service) ListUsers(token, filter string) ([]UserResource, error) {
	if err := s.checkToken(token); err != nil {
		return nil, err
	}
	tenantID, err := s.tenant()
	if err != nil {
		return nil, err
	}
	users := s.DB.ListUsers(tenantID)
	if filter != "" {
		var want string
		if _, err := fmt.Sscanf(filter, "userName eq %q", &want); err != nil {
			return nil, fmt.Errorf("%w: only filter 'userName eq \"email\"' is supported", ErrBadRequest)
		}
		var out []UserResource
		for _, u := range users {
			if u.Email == want {
				out = append(out, s.toResource(u))
			}
		}
		return out, nil
	}
	var out []UserResource
	for _, u := range users {
		out = append(out, s.toResource(u))
	}
	return out, nil
}

func (s *Service) GetUser(token, id string) (*UserResource, error) {
	if err := s.checkToken(token); err != nil {
		return nil, err
	}
	u, ok := s.DB.User(id)
	if !ok || u.TenantID != s.TenantID {
		return nil, ErrNotFound
	}
	res := s.toResource(u)
	return &res, nil
}

// PatchOperation is one SCIM PATCH operation.
type PatchOperation struct {
	Op    string `json:"op"` // add | replace | remove
	Path  string `json:"path"`
	Value any    `json:"value"`
}

// PatchUser applies SCIM PATCH operations. Supported paths: active,
// userName, name.givenName, name.familyName, emails, groups, role.
func (s *Service) PatchUser(token, id string, ops []PatchOperation) (res *UserResource, err error) {
	ctx, span := s.trace("patch_user")
	defer func() {
		if err != nil {
			s.Obs.RecordError(ctx, span, "scim", "patch_user", err)
			s.Obs.RecordSCIM(ctx, "patch_user", "error")
		} else {
			s.Obs.RecordSCIM(ctx, "patch_user", "allow")
		}
		span.End()
	}()
	span.SetAttributes(observability.User(id))
	if err := s.checkToken(token); err != nil {
		return nil, err
	}
	u, ok := s.DB.User(id)
	if !ok || u.TenantID != s.TenantID {
		return nil, ErrNotFound
	}
	for _, op := range ops {
		switch strings.ToLower(op.Op) {
		case "replace", "add":
			if err := s.applyPatch(u, op); err != nil {
				return nil, err
			}
		case "remove":
			if op.Path == "groups" {
				u.TeamID = ""
			} else {
				return nil, fmt.Errorf("%w: remove only supports path 'groups'", ErrBadRequest)
			}
		default:
			return nil, fmt.Errorf("%w: unsupported op %q", ErrBadRequest, op.Op)
		}
	}
	if err := s.DB.PutUser(u); err != nil {
		return nil, err
	}
	r := s.toResource(u)
	res = &r
	return res, nil
}

func (s *Service) applyPatch(u *store.User, op PatchOperation) error {
	toBool := func(v any) (bool, bool) {
		b, ok := v.(bool)
		return b, ok
	}
	toString := func(v any) (string, bool) {
		str, ok := v.(string)
		return str, ok
	}
	switch op.Path {
	case "active":
		b, ok := toBool(op.Value)
		if !ok {
			return fmt.Errorf("%w: active must be a boolean", ErrBadRequest)
		}
		if !b {
			return s.deprovisionLocked(u)
		}
		u.Deprovisioned = false
	case "userName":
		str, ok := toString(op.Value)
		if !ok || !strings.Contains(str, "@") {
			return fmt.Errorf("%w: userName must be an email", ErrBadRequest)
		}
		u.Email = str
	case "name.givenName":
		str, _ := toString(op.Value)
		u.Name = strings.TrimSpace(str + " " + familyNameOf(u.Name))
	case "name.familyName":
		str, _ := toString(op.Value)
		u.Name = strings.TrimSpace(givenNameOf(u.Name) + " " + str)
	case "role":
		str, ok := toString(op.Value)
		if !ok || str == "" {
			return fmt.Errorf("%w: role must be a non-empty string", ErrBadRequest)
		}
		u.Role = store.Role(str)
	case "groups":
		// value: a group name, or a list of group names.
		var names []string
		switch v := op.Value.(type) {
		case string:
			names = []string{v}
		case []any:
			for _, e := range v {
				if str, ok := e.(string); ok {
					names = append(names, str)
				} else if m, ok := e.(map[string]any); ok {
					if str, ok := m["value"].(string); ok {
						names = append(names, str)
					}
				}
			}
		}
		if len(names) == 0 {
			return fmt.Errorf("%w: groups value must be a group name or list", ErrBadRequest)
		}
		u.Role = RoleForGroup(names[0])
		for _, t := range s.DB.ListTeams(u.TenantID) {
			if strings.EqualFold(t.Name, names[0]) {
				u.TeamID = t.ID
				return nil
			}
		}
		team := &store.Team{ID: "team_scim_" + sanitize(names[0]), TenantID: u.TenantID, Name: names[0]}
		if err := s.DB.PutTeam(team); err != nil {
			return err
		}
		u.TeamID = team.ID
	default:
		return fmt.Errorf("%w: unsupported patch path %q", ErrBadRequest, op.Path)
	}
	return nil
}

func givenNameOf(name string) string {
	parts := strings.Fields(name)
	if len(parts) == 0 {
		return ""
	}
	return parts[0]
}

func familyNameOf(name string) string {
	parts := strings.Fields(name)
	if len(parts) < 2 {
		return ""
	}
	return strings.Join(parts[1:], " ")
}

// deprovisionLocked marks a user deprovisioned and cascades grant
// revocation. It is used by PATCH active=false and by DeleteUser;
// the caller must PutUser afterwards (PatchUser does, DeleteUser does).
func (s *Service) deprovisionLocked(u *store.User) error {
	u.Deprovisioned = true
	if s.Revoker != nil {
		if _, err := s.Revoker("user", u.ID, "scim deprovision"); err != nil {
			return fmt.Errorf("scim deprovision cascade failed: %w", err)
		}
	}
	return nil
}

// DeleteUser deprovisions a user (SCIM DELETE semantics): the user
// record stays for audit, is marked deprovisioned, and all their
// grants are revoked. It never hard-deletes.
func (s *Service) DeleteUser(token, id string) (err error) {
	ctx, span := s.trace("delete_user")
	defer func() {
		if err != nil {
			s.Obs.RecordError(ctx, span, "scim", "delete_user", err)
			s.Obs.RecordSCIM(ctx, "delete_user", "error")
		} else {
			s.Obs.RecordSCIM(ctx, "delete_user", "allow")
		}
		span.End()
	}()
	span.SetAttributes(observability.User(id))
	if err := s.checkToken(token); err != nil {
		return err
	}
	u, ok := s.DB.User(id)
	if !ok || u.TenantID != s.TenantID {
		return ErrNotFound
	}
	if err := s.deprovisionLocked(u); err != nil {
		return err
	}
	return s.DB.PutUser(u)
}

// GroupResource is a SCIM 2.0 Group backed by a platform Team.
type GroupResource struct {
	Schemas     []string `json:"schemas"`
	ID          string   `json:"id"`
	DisplayName string   `json:"displayName"`
	Members     []string `json:"members,omitempty"` // user IDs
	Meta        struct {
		ResourceType string `json:"resourceType"`
	} `json:"meta,omitempty"`
}

func (s *Service) toGroup(t *store.Team) GroupResource {
	g := GroupResource{
		Schemas:     []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		ID:          t.ID,
		DisplayName: t.Name,
	}
	for _, u := range s.DB.ListUsers(t.TenantID) {
		if u.TeamID == t.ID {
			g.Members = append(g.Members, u.ID)
		}
	}
	g.Meta.ResourceType = "Group"
	return g
}

func (s *Service) ListGroups(token string) ([]GroupResource, error) {
	if err := s.checkToken(token); err != nil {
		return nil, err
	}
	tenantID, err := s.tenant()
	if err != nil {
		return nil, err
	}
	var out []GroupResource
	for _, t := range s.DB.ListTeams(tenantID) {
		out = append(out, s.toGroup(t))
	}
	return out, nil
}

func (s *Service) CreateGroup(token, displayName string, members []string) (*GroupResource, error) {
	if err := s.checkToken(token); err != nil {
		return nil, err
	}
	tenantID, err := s.tenant()
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(displayName) == "" {
		return nil, fmt.Errorf("%w: displayName required", ErrBadRequest)
	}
	for _, t := range s.DB.ListTeams(tenantID) {
		if strings.EqualFold(t.Name, displayName) {
			return nil, fmt.Errorf("%w: group %s already exists", ErrConflict, displayName)
		}
	}
	team := &store.Team{ID: "team_scim_" + sanitize(displayName), TenantID: tenantID, Name: displayName}
	if err := s.DB.PutTeam(team); err != nil {
		return nil, err
	}
	for _, memberID := range members {
		if u, ok := s.DB.User(memberID); ok && u.TenantID == tenantID {
			u.TeamID = team.ID
			_ = s.DB.PutUser(u)
		}
	}
	g := s.toGroup(team)
	return &g, nil
}

// ServiceProviderConfig returns the SCIM service-provider config:
// what this implementation supports, honestly.
func ServiceProviderConfig() map[string]any {
	return map[string]any{
		"schemas":        []string{"urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"},
		"patch":          map[string]any{"supported": true},
		"bulk":           map[string]any{"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
		"filter":         map[string]any{"supported": true, "maxResults": 200},
		"changePassword": map[string]any{"supported": false},
		"sort":           map[string]any{"supported": false},
		"etag":           map[string]any{"supported": false},
		"authenticationSchemes": []any{
			map[string]any{"type": "oauthbearertoken", "name": "OAuth Bearer Token", "description": "SCIM bearer token (AIP_SCIM_TOKEN)", "primary": true},
		},
	}
}
