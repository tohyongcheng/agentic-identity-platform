package scim

import (
	"strings"
	"testing"

	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
)

func testService(t *testing.T) (*Service, *store.DB) {
	t.Helper()
	db := store.New("")
	_ = db.PutTenant(&store.Tenant{ID: "tnt", Name: "Acme"})
	_ = db.PutTeam(&store.Team{ID: "team", TenantID: "tnt", Name: "Platform"})
	revoked := []string{}
	svc := &Service{
		DB: db, Token: "scim-secret", TenantID: "tnt",
		Revoker: func(kind, id, reason string) (int, error) {
			revoked = append(revoked, kind+":"+id)
			return 1, nil
		},
	}
	_ = revoked
	return svc, db
}

func TestSCIMAuthRequired(t *testing.T) {
	svc, _ := testService(t)
	if _, err := svc.ListUsers("wrong-token", ""); err != ErrUnauthorized {
		t.Fatalf("wrong token must be ErrUnauthorized, got %v", err)
	}
	if _, err := svc.ListUsers("", ""); err != ErrUnauthorized {
		t.Fatal("missing token must be ErrUnauthorized")
	}
	svc.Token = ""
	if _, err := svc.ListUsers("anything", ""); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Fatalf("unconfigured SCIM must fail with 'not configured', got %v", err)
	}
}

func TestSCIMCreateListGetUser(t *testing.T) {
	svc, db := testService(t)
	res, err := svc.CreateUser("scim-secret", CreateUserRequest{
		UserName: "alice@acme.example",
		Name: struct {
			GivenName  string `json:"givenName,omitempty"`
			FamilyName string `json:"familyName,omitempty"`
		}{GivenName: "Alice", FamilyName: "Acme"},
		Emails: []struct {
			Value string `json:"value"`
		}{{Value: "alice@acme.example"}},
		Groups: []GroupRef{{Value: "team-admins"}},
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if !res.Active || res.UserName != "alice@acme.example" {
		t.Fatalf("created user wrong: %+v", res)
	}
	u, ok := db.User(res.ID)
	if !ok || u.Role != store.RoleTeamAdmin {
		t.Fatalf("group team-admins must map to team_admin role, got %+v", u)
	}
	// Duplicate.
	if _, err := svc.CreateUser("scim-secret", CreateUserRequest{UserName: "alice@acme.example"}); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("duplicate create must be 409-style, got %v", err)
	}
	// Bad email.
	if _, err := svc.CreateUser("scim-secret", CreateUserRequest{UserName: "not-an-email"}); err == nil {
		t.Fatal("non-email userName must fail")
	}
	// List + filter.
	users, err := svc.ListUsers("scim-secret", "")
	if err != nil || len(users) != 1 {
		t.Fatalf("list: %v %d", err, len(users))
	}
	filtered, err := svc.ListUsers("scim-secret", `userName eq "alice@acme.example"`)
	if err != nil || len(filtered) != 1 {
		t.Fatalf("filter list: %v %d", err, len(filtered))
	}
	none, err := svc.ListUsers("scim-secret", `userName eq "nobody@acme.example"`)
	if err != nil || len(none) != 0 {
		t.Fatalf("filter miss must be empty: %v %d", err, len(none))
	}
	if _, err := svc.ListUsers("scim-secret", `emails eq "x"`); err == nil {
		t.Fatal("unsupported filter must fail, not be silently ignored")
	}
	// Get.
	got, err := svc.GetUser("scim-secret", res.ID)
	if err != nil || got.ID != res.ID {
		t.Fatalf("get: %v %+v", err, got)
	}
	if _, err := svc.GetUser("scim-secret", "nope"); err != ErrNotFound {
		t.Fatalf("get missing must be ErrNotFound, got %v", err)
	}
}

func TestSCIMPatchAndDeprovisionCascade(t *testing.T) {
	svc, db := testService(t)
	revokeCalls := 0
	svc.Revoker = func(kind, id, reason string) (int, error) {
		revokeCalls++
		if kind != "user" {
			t.Fatalf("deprovision must revoke kind=user, got %s", kind)
		}
		return 1, nil
	}
	res, err := svc.CreateUser("scim-secret", CreateUserRequest{UserName: "bob@acme.example"})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	// Patch role + name.
	patched, err := svc.PatchUser("scim-secret", res.ID, []PatchOperation{
		{Op: "replace", Path: "role", Value: "secops"},
		{Op: "replace", Path: "name.familyName", Value: "Builder"},
	})
	if err != nil {
		t.Fatalf("patch: %v", err)
	}
	u, _ := db.User(res.ID)
	if u.Role != store.RoleSecOps {
		t.Fatalf("patch role must apply, got %s", u.Role)
	}
	if patched.UserName != "bob@acme.example" {
		t.Fatalf("patch must keep userName: %+v", patched)
	}
	// Unsupported patch path.
	if _, err := svc.PatchUser("scim-secret", res.ID, []PatchOperation{{Op: "replace", Path: "password", Value: "x"}}); err == nil {
		t.Fatal("unsupported patch path must fail")
	}
	// Deactivate via PATCH -> deprovision + revoke cascade.
	if _, err := svc.PatchUser("scim-secret", res.ID, []PatchOperation{{Op: "replace", Path: "active", Value: false}}); err != nil {
		t.Fatalf("patch active=false: %v", err)
	}
	if revokeCalls != 1 {
		t.Fatalf("deprovision must cascade revoke exactly once, got %d", revokeCalls)
	}
	u, _ = db.User(res.ID)
	if !u.Deprovisioned {
		t.Fatal("deactivated user must be marked deprovisioned")
	}
	// Reactivate.
	if _, err := svc.PatchUser("scim-secret", res.ID, []PatchOperation{{Op: "replace", Path: "active", Value: true}}); err != nil {
		t.Fatalf("reactivate: %v", err)
	}
	u, _ = db.User(res.ID)
	if u.Deprovisioned {
		t.Fatal("reactivated user must not be deprovisioned")
	}
	// DELETE deprovisions (no hard delete) and cascades again.
	if err := svc.DeleteUser("scim-secret", res.ID); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if revokeCalls != 2 {
		t.Fatalf("delete must cascade revoke, got %d calls", revokeCalls)
	}
	if _, ok := db.User(res.ID); !ok {
		t.Fatal("SCIM delete must NOT hard-delete the user record (audit)")
	}
	if err := svc.DeleteUser("scim-secret", "nope"); err != ErrNotFound {
		t.Fatalf("delete missing must be ErrNotFound, got %v", err)
	}
}

func TestSCIMGroups(t *testing.T) {
	svc, _ := testService(t)
	g, err := svc.CreateGroup("scim-secret", "Data Team", nil)
	if err != nil {
		t.Fatalf("create group: %v", err)
	}
	if g.DisplayName != "Data Team" || g.ID == "" {
		t.Fatalf("group wrong: %+v", g)
	}
	if _, err := svc.CreateGroup("scim-secret", "Data Team", nil); err == nil {
		t.Fatal("duplicate group must fail")
	}
	groups, err := svc.ListGroups("scim-secret")
	if err != nil || len(groups) != 2 { // Platform + Data Team
		t.Fatalf("list groups: %v %d", err, len(groups))
	}
	// Create a user in the group via CreateUser groups.
	res, err := svc.CreateUser("scim-secret", CreateUserRequest{UserName: "carol@acme.example", Groups: []GroupRef{{Value: "Data Team"}}})
	if err != nil {
		t.Fatalf("create user in group: %v", err)
	}
	groups, _ = svc.ListGroups("scim-secret")
	for _, gr := range groups {
		if gr.DisplayName == "Data Team" {
			found := false
			for _, m := range gr.Members {
				if m == res.ID {
					found = true
				}
			}
			if !found {
				t.Fatalf("group members must include the user: %+v", gr)
			}
		}
	}
}

func TestRoleForGroup(t *testing.T) {
	cases := map[string]store.Role{
		"tenant-admins": store.RoleTenantAdmin,
		"Admins":        store.RoleTenantAdmin,
		"secops":        store.RoleSecOps,
		"team-admins":   store.RoleTeamAdmin,
		"auditors":      store.RoleAuditor,
		"random-team":   store.RoleUser,
		"":              store.RoleUser,
	}
	for g, want := range cases {
		if got := RoleForGroup(g); got != want {
			t.Fatalf("RoleForGroup(%q) = %s, want %s", g, got, want)
		}
	}
}

func TestServiceProviderConfig(t *testing.T) {
	cfg := ServiceProviderConfig()
	if cfg["bulk"].(map[string]any)["supported"] != false {
		t.Fatal("bulk must be honestly unsupported")
	}
	if cfg["patch"].(map[string]any)["supported"] != true {
		t.Fatal("patch must be supported")
	}
}
