package api

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
)

func decodeAgent(t *testing.T, recBody string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(recBody), &m); err != nil {
		t.Fatalf("decode agent response: %v", err)
	}
	return m
}

func TestCreateAgent(t *testing.T) {
	srv, db := testServer(t)
	admin := login(t, srv, "admin@acme.example")

	rec := doReq(t, srv, "POST", "/v1/agents", map[string]any{
		"name": "new-reviewer", "description": "Reviews code",
		"spiffe_id":       "spiffe://acme.example/agents/new-reviewer",
		"attest_endpoint": "https://peer.example:8080",
	}, admin, nil)
	if rec.Code != 201 {
		t.Fatalf("create agent: want 201 got %d %s", rec.Code, rec.Body.String())
	}
	created := decodeAgent(t, rec.Body.String())
	if created["name"] != "new-reviewer" || created["description"] != "Reviews code" {
		t.Fatalf("created agent fields wrong: %v", created)
	}
	if created["tenant_id"] != "tnt" || created["owner_user_id"] != "usr-admin" {
		t.Fatalf("created agent tenant/owner wrong: %v", created)
	}
	if created["id"] == "" || created["id"] == nil {
		t.Fatal("created agent has no id")
	}
	// Persisted in the store and visible via the list endpoint.
	if _, ok := db.Agent(created["id"].(string)); !ok {
		t.Fatal("created agent not in store")
	}
	rec = doReq(t, srv, "GET", "/v1/agents", nil, admin, nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "new-reviewer") {
		t.Fatalf("list agents after create: %d %s", rec.Code, rec.Body.String())
	}
	// Audit: agent_created event, no secret material in the detail.
	found := false
	for _, e := range db.AuditList("tnt", 100) {
		if e.Action == "agent_created" && strings.Contains(e.Detail, "new-reviewer") {
			found = true
		}
	}
	if !found {
		t.Fatal("no agent_created audit event")
	}
}

func TestCreateAgentValidation(t *testing.T) {
	srv, _ := testServer(t)
	admin := login(t, srv, "admin@acme.example")

	cases := []struct {
		name string
		body map[string]any
	}{
		{"missing name", map[string]any{"description": "x"}},
		{"blank name", map[string]any{"name": "   "}},
		{"bad spiffe id", map[string]any{"name": "a", "spiffe_id": "not-a-spiffe-id"}},
		{"spiffe id without path", map[string]any{"name": "a", "spiffe_id": "spiffe://acme.example"}},
		{"bad attest endpoint", map[string]any{"name": "a", "attest_endpoint": "ftp://peer.example"}},
		{"attest endpoint no host", map[string]any{"name": "a", "attest_endpoint": "https://"}},
		{"unknown team", map[string]any{"name": "a", "team_id": "nope"}},
		{"cross-tenant team", map[string]any{"name": "a", "team_id": "team2"}},
		{"unknown owner", map[string]any{"name": "a", "owner_user_id": "usr-nope"}},
		{"cross-tenant owner", map[string]any{"name": "a", "owner_user_id": "usr-admin2"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := doReq(t, srv, "POST", "/v1/agents", tc.body, admin, nil)
			if rec.Code != 400 {
				t.Fatalf("%s: want 400 got %d %s", tc.name, rec.Code, rec.Body.String())
			}
		})
	}
}

func TestCreateAgentDuplicate(t *testing.T) {
	srv, _ := testServer(t)
	admin := login(t, srv, "admin@acme.example")

	// Same name as the seeded agent in tnt.
	rec := doReq(t, srv, "POST", "/v1/agents", map[string]any{"name": "code-reviewer"}, admin, nil)
	if rec.Code != 409 {
		t.Fatalf("duplicate name: want 409 got %d %s", rec.Code, rec.Body.String())
	}
	// Same name in a different tenant is fine: create as tnt2's admin.
	admin2 := login(t, srv, "admin@other.example")
	rec = doReq(t, srv, "POST", "/v1/agents", map[string]any{"name": "code-reviewer"}, admin2, nil)
	if rec.Code != 201 {
		t.Fatalf("same name in another tenant: want 201 got %d %s", rec.Code, rec.Body.String())
	}
}

func TestCreateAgentRBAC(t *testing.T) {
	cases := []struct {
		email string
		want  int
	}{
		{"admin@acme.example", 201},
		{"secops@acme.example", 201},
		{"teamadmin@acme.example", 201},
		{"owner@acme.example", 201}, // agent owner creating for themselves
		{"user1@acme.example", 403},
		{"auditor@acme.example", 403},
	}
	for _, tc := range cases {
		t.Run(tc.email, func(t *testing.T) {
			srv, _ := testServer(t)
			c := login(t, srv, tc.email)
			rec := doReq(t, srv, "POST", "/v1/agents", map[string]any{"name": "rbac-agent"}, c, nil)
			if rec.Code != tc.want {
				t.Fatalf("create agent as %s: want %d got %d %s", tc.email, tc.want, rec.Code, rec.Body.String())
			}
		})
	}
}

func TestCreateAgentOwnerRules(t *testing.T) {
	srv, _ := testServer(t)
	owner := login(t, srv, "owner@acme.example")
	admin := login(t, srv, "admin@acme.example")

	// Agent owner naming someone else as owner → 403.
	rec := doReq(t, srv, "POST", "/v1/agents", map[string]any{"name": "x", "owner_user_id": "usr-user1"}, owner, nil)
	if rec.Code != 403 {
		t.Fatalf("owner creating for another user: want 403 got %d %s", rec.Code, rec.Body.String())
	}
	// Agent owner naming themselves explicitly → 201.
	rec = doReq(t, srv, "POST", "/v1/agents", map[string]any{"name": "x", "owner_user_id": "usr-owner"}, owner, nil)
	if rec.Code != 201 {
		t.Fatalf("owner creating for self: want 201 got %d %s", rec.Code, rec.Body.String())
	}
	// Admin naming another user in the tenant as owner → 201, owner recorded.
	rec = doReq(t, srv, "POST", "/v1/agents", map[string]any{"name": "y", "owner_user_id": "usr-user1"}, admin, nil)
	if rec.Code != 201 {
		t.Fatalf("admin creating for another user: want 201 got %d %s", rec.Code, rec.Body.String())
	}
	if m := decodeAgent(t, rec.Body.String()); m["owner_user_id"] != "usr-user1" {
		t.Fatalf("owner not recorded: %v", m)
	}
	// Unauthenticated → 401.
	rec = doReq(t, srv, "POST", "/v1/agents", map[string]any{"name": "z"}, nil, nil)
	if rec.Code != 401 {
		t.Fatalf("unauthenticated create: want 401 got %d", rec.Code)
	}
}

func TestCreateAgentStoreConformance(t *testing.T) {
	// The created agent round-trips through the store interface:
	// PutAgent → Agent → ListAgents, with the description preserved.
	srv, db := testServer(t)
	admin := login(t, srv, "admin@acme.example")
	rec := doReq(t, srv, "POST", "/v1/agents", map[string]any{
		"name": "roundtrip", "description": "round trip check",
		"team_id": "team", "spiffe_id": "spiffe://acme.example/agents/roundtrip",
	}, admin, nil)
	if rec.Code != 201 {
		t.Fatalf("create: want 201 got %d %s", rec.Code, rec.Body.String())
	}
	id := decodeAgent(t, rec.Body.String())["id"].(string)
	a, ok := db.Agent(id)
	if !ok || a.Description != "round trip check" || a.TeamID != "team" {
		t.Fatalf("stored agent wrong: %+v ok=%v", a, ok)
	}
	var found *store.Agent
	for _, x := range db.ListAgents("tnt") {
		if x.ID == id {
			found = x
		}
	}
	if found == nil || found.SPIFFEID != "spiffe://acme.example/agents/roundtrip" {
		t.Fatal("created agent missing from ListAgents")
	}
}
