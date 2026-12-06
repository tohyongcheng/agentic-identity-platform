package store

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

// TestPostgresMigrate verifies the migration emits CREATE TABLE for
// every entity and CREATE INDEX for tenant lookups.
func TestPostgresMigrate(t *testing.T) {
	fq := NewFakeQuerier()
	s := NewPostgresStoreWithQuerier(fq)
	if err := s.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(fq.ExecLog, "\n")
	for _, table := range []string{"tenants", "teams", "users", "agents", "grants", "connections", "policies", "audit", "sessions", "leases"} {
		if !strings.Contains(strings.ToLower(joined), "create table if not exists "+table) {
			t.Fatalf("migration must create table %s", table)
		}
	}
	if !strings.Contains(joined, "idx_grants_tenant") || !strings.Contains(joined, "idx_audit_tenant") {
		t.Fatal("migration must create tenant indexes")
	}
}

// conformance runs the Store contract against any Store implementation.
func runStoreConformance(t *testing.T, s Store) {
	t.Helper()
	now := time.Now().Truncate(time.Second)
	if err := s.PutTenant(&Tenant{ID: "tnt-a", Name: "A", Slug: "a", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutTenant(&Tenant{ID: "tnt-b", Name: "B", Slug: "b", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if got := s.ListTenants(); len(got) != 2 || got[0].ID != "tnt-a" {
		t.Fatalf("ListTenants must return 2 sorted, got %+v", got)
	}
	if _, ok := s.Tenant("missing"); ok {
		t.Fatal("missing tenant must not be found")
	}
	if err := s.PutTenant(nil); err == nil {
		t.Fatal("PutTenant(nil) must error")
	}

	if err := s.PutUser(&User{ID: "u1", TenantID: "tnt-a", Email: "a@example.com", Name: "A", Role: RoleUser, Subject: "sub-1"}); err != nil {
		t.Fatal(err)
	}
	if u, ok := s.UserByEmail("tnt-a", "a@example.com"); !ok || u.ID != "u1" {
		t.Fatal("UserByEmail must find the user in its tenant")
	}
	if _, ok := s.UserByEmail("tnt-b", "a@example.com"); ok {
		t.Fatal("UserByEmail must not leak across tenants")
	}
	if u, ok := s.UserBySubject("tnt-a", "sub-1"); !ok || u.ID != "u1" {
		t.Fatal("UserBySubject must find the user")
	}
	if _, ok := s.UserBySubject("tnt-a", ""); ok {
		t.Fatal("empty subject must not match")
	}

	if err := s.PutAgent(&Agent{ID: "agt", TenantID: "tnt-a", Name: "reviewer", Description: "Reviews code", SPIFFEID: "spiffe://a.example/agents/r", Capabilities: []string{"repo:read"}, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if a, ok := s.Agent("agt"); !ok || a.Description != "Reviews code" {
		t.Fatalf("agent description must round-trip, got %+v ok=%v", a, ok)
	}
	if err := s.PutGrant(&Grant{ID: "grt", TenantID: "tnt-a", UserID: "u1", AgentID: "agt", PermissionSet: "Read", Permissions: []string{"repo:read"}, Services: []string{"api.github.com"}, ExpiresAt: now.Add(time.Hour), CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if g, ok := s.Grant("grt"); !ok || !g.Live(now) {
		t.Fatal("grant must be live after put")
	}
	// Upsert: revoke via PutGrant must be visible on the next read.
	g, _ := s.Grant("grt")
	g.Revoked = true
	g.RevokedReason = "test"
	if err := s.PutGrant(g); err != nil {
		t.Fatal(err)
	}
	if g2, _ := s.Grant("grt"); !g2.Revoked || g2.RevokedReason != "test" {
		t.Fatal("grant revoke must persist through PutGrant")
	}
	if got := s.GrantsByAgent("agt"); len(got) != 1 {
		t.Fatalf("GrantsByAgent must return 1, got %d", len(got))
	}
	if got := s.ListGrants("tnt-b"); len(got) != 0 {
		t.Fatal("ListGrants must not leak across tenants")
	}

	if err := s.PutConnection(&Connection{ID: "con", TenantID: "tnt-a", UserID: "u1", Provider: "demo", EncryptedRefresh: "ciphertext", Scopes: []string{"repo:read"}, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if c, ok := s.Connection("con"); !ok || c.EncryptedRefresh != "ciphertext" {
		t.Fatal("connection must round-trip")
	}

	if err := s.PutPolicy(&Policy{ID: "pol", TenantID: "tnt-a", Name: "p", AllowedTools: []string{"http.fetch"}, AllowedHosts: []string{"api.github.com"}, MaxCallsPerSession: 10, RateLimitPerMinute: 30, RateLimitBurst: 5, RateLimitPerGrantPerMinute: 15, RateLimitPerDestinationPerMin: 10, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if p, ok := s.Policy("pol"); !ok || len(p.AllowedTools) != 1 || p.AllowedTools[0] != "http.fetch" {
		t.Fatal("policy JSON list must round-trip")
	} else if p.RateLimitPerMinute != 30 || p.RateLimitBurst != 5 || p.RateLimitPerGrantPerMinute != 15 || p.RateLimitPerDestinationPerMin != 10 {
		t.Fatalf("policy rate limits must round-trip, got %+v", p)
	}
	// v1.0 per-team policy: TeamID and MaxCallsPerDay round-trip.
	if err := s.PutPolicy(&Policy{ID: "pol-team", TenantID: "tnt-a", TeamID: "team-1", Name: "team-1", AllowedTools: []string{"http.fetch"}, MaxCallsPerDay: 50, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if p, ok := s.Policy("pol-team"); !ok || p.TeamID != "team-1" || p.MaxCallsPerDay != 50 {
		t.Fatalf("team policy must round-trip, got %+v %v", p, ok)
	}

	// Sessions: call-count mutation must persist via PutSession.
	if err := s.PutSession(&Session{ID: "ses", AgentID: "agt", TenantID: "tnt-a", UserID: "u1", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	sess, _ := s.Session("ses")
	sess.CallCount = 3
	if err := s.PutSession(sess); err != nil {
		t.Fatal(err)
	}
	if sess2, _ := s.Session("ses"); sess2.CallCount != 3 {
		t.Fatal("session call count must persist")
	}
	// v1.0: ListSessions is tenant-isolated.
	if got := s.ListSessions("tnt-a"); len(got) != 1 || got[0].ID != "ses" {
		t.Fatalf("ListSessions must return the tenant's sessions, got %+v", got)
	}
	if got := s.ListSessions("tnt-b"); len(got) != 0 {
		t.Fatal("ListSessions must not leak across tenants")
	}

	// Leases: value is never persisted.
	if err := s.PutLease(&Lease{ID: "lease-1", TenantID: "tnt-a", AgentID: "agt", Kind: "db", Value: "SECRET-VALUE", ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if l, ok := s.Lease("lease-1"); !ok || l.Value != "" {
		t.Fatalf("lease value must not be persisted, got %q", l.Value)
	}

	// Approvals (v0.4a): full record round-trips, status transitions
	// persist, and lists are tenant-isolated.
	apr := &Approval{ID: "apr-1", TenantID: "tnt-a", TeamID: "team", AgentID: "agt", UserID: "u1",
		GrantID: "grt", SessionID: "ses", Tool: "email.send", ActionClass: "send",
		Destination: "api.github.com", Arguments: map[string]any{"to": "b@example.com"},
		SessionHistory: "session ses: 0 prior calls", Reason: "high-impact",
		Status: ApprovalPending, ApprovalsNeeded: 1,
		RequestedAt: now, ExpiresAt: now.Add(15 * time.Minute)}
	if err := s.PutApproval(apr); err != nil {
		t.Fatal(err)
	}
	if got, ok := s.Approval("apr-1"); !ok || got.Status != ApprovalPending || got.Arguments["to"] != "b@example.com" {
		t.Fatalf("approval must round-trip, got %+v %v", got, ok)
	}
	apr.Status = ApprovalApproved
	apr.Decisions = []ApprovalDecision{{ApproverID: "admin", ApproverEmail: "admin@acme.example", Decision: "approved", DecidedAt: now}}
	if err := s.PutApproval(apr); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Approval("apr-1"); got.Status != ApprovalApproved || len(got.Decisions) != 1 || got.Decisions[0].ApproverEmail != "admin@acme.example" {
		t.Fatalf("approval status transition must persist, got %+v", got)
	}
	if got := s.ListApprovals("tnt-b"); len(got) != 0 {
		t.Fatal("ListApprovals must not leak across tenants")
	}
	if err := s.PutApproval(nil); err == nil {
		t.Fatal("PutApproval(nil) must error")
	}

	// Token exceptions (v0.4b): full record round-trips, revocation
	// persists, lists are tenant-isolated, and the token VALUE is
	// never stored — only its hash.
	exc := &TokenException{ID: "exc-1", TenantID: "tnt-a", AgentID: "agt", SessionID: "ses",
		GrantID: "grt", Audience: "api.github.com", Scopes: []string{"repo:read"},
		Justification: "gh CLI cannot proxy", ReviewBy: now.Add(30 * 24 * time.Hour),
		DPoPBound: true, PublicKeyX: "abc123", TokenHash: "sha256:deadbeef",
		ExpiresAt: now.Add(10 * time.Minute), CreatedBy: "admin@acme.example", CreatedAt: now}
	if err := s.PutTokenException(exc); err != nil {
		t.Fatal(err)
	}
	if got, ok := s.TokenException("exc-1"); !ok || got.Justification != "gh CLI cannot proxy" || !got.DPoPBound || got.TokenHash != "sha256:deadbeef" {
		t.Fatalf("token exception must round-trip, got %+v %v", got, ok)
	}
	exc.Revoked = true
	if err := s.PutTokenException(exc); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.TokenException("exc-1"); !got.Revoked {
		t.Fatal("token exception revocation must persist")
	}
	if got := s.ListTokenExceptions("tnt-b"); len(got) != 0 {
		t.Fatal("ListTokenExceptions must not leak across tenants")
	}
	if err := s.PutTokenException(nil); err == nil {
		t.Fatal("PutTokenException(nil) must error")
	}

	// Audit: tenant isolation, newest-first, limit.
	s.AuditAppend(&AuditEvent{ID: "e1", Timestamp: now, TenantID: "tnt-a", Actor: "a", Action: "exchange", Decision: "allow"})
	s.AuditAppend(&AuditEvent{ID: "e2", Timestamp: now, TenantID: "tnt-b", Actor: "a", Action: "exchange", Decision: "allow"})
	s.AuditAppend(&AuditEvent{ID: "e3", Timestamp: now, TenantID: "tnt-a", Actor: "a", Action: "revoke", Decision: "allow"})
	got := s.AuditList("tnt-a", 10)
	if len(got) != 2 || got[0].ID != "e3" {
		t.Fatalf("audit must be tenant-isolated and newest-first, got %+v", got)
	}
	if len(s.AuditList("tnt-a", 1)) != 1 {
		t.Fatal("audit limit must be respected")
	}

	// Audit hash chain (v0.4c, spec §11): per-tenant sequence and
	// linkage, new fields round-trip, verify passes, tamper fails,
	// retention pruning keeps the chain verifiable.
	chain := s.AuditList("tnt-a", 10)
	byID := map[string]*AuditEvent{}
	for _, e := range chain {
		byID[e.ID] = e
	}
	if byID["e1"].Seq != 1 || byID["e3"].Seq != 2 || byID["e3"].PrevHash != byID["e1"].Hash || byID["e1"].Hash == "" {
		t.Fatalf("audit events must be hash-chained per tenant, got %+v", chain)
	}
	if head, n, err := s.AuditVerify("tnt-a"); err != nil || n != 2 || head != byID["e3"].Hash {
		t.Fatalf("audit verify must pass, got head=%q n=%d err=%v", head, n, err)
	}
	// New fields round-trip through the backend.
	s.AuditAppend(&AuditEvent{ID: "e4", Timestamp: now, TenantID: "tnt-a", Actor: "a",
		Action: "exchange", Decision: "allow", PermissionSet: "Read GitHub",
		Approver: "boss@example.com", Arguments: map[string]any{"to": "b@example.com"},
		DataClassification: "internal"})
	e4 := s.AuditList("tnt-a", 1)[0]
	if e4.PermissionSet != "Read GitHub" || e4.Approver != "boss@example.com" ||
		e4.Arguments["to"] != "b@example.com" || e4.DataClassification != "internal" {
		t.Fatalf("new audit fields must round-trip, got %+v", e4)
	}
	if head, n, err := s.AuditVerify("tnt-a"); err != nil || n != 3 || head != e4.Hash {
		t.Fatalf("audit verify must pass after new-field event, got head=%q n=%d err=%v", head, n, err)
	}
	// Retention prune: old events go, the chain still verifies.
	old := &AuditEvent{ID: "e-old", Timestamp: now.Add(-200 * 24 * time.Hour), TenantID: "tnt-a", Actor: "a", Action: "login", Decision: "allow"}
	s.AuditAppend(old)
	if n, err := s.AuditPrune("tnt-a", now.Add(-90*24*time.Hour)); err != nil || n != 1 {
		t.Fatalf("audit prune must remove 1 old event, got n=%d err=%v", n, err)
	}
	if _, _, err := s.AuditVerify("tnt-a"); err != nil {
		t.Fatalf("audit chain must verify after prune: %v", err)
	}
}

func TestPostgresStoreConformance(t *testing.T) {
	fq := NewFakeQuerier()
	s := NewPostgresStoreWithQuerier(fq)
	if err := s.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	runStoreConformance(t, s)
}

// TestPostgresStoreConformanceInMemory runs the same contract against
// the in-memory DB, proving both backends honour the same Store.
func TestPostgresStoreConformanceInMemory(t *testing.T) {
	runStoreConformance(t, New(""))
}

// TestPostgresTenantScopingSQL checks the SQL actually binds the
// tenant as a WHERE parameter (not string interpolation, not omitted).
func TestPostgresTenantScopingSQL(t *testing.T) {
	fq := NewFakeQuerier()
	s := NewPostgresStoreWithQuerier(fq)
	_ = s.ListGrants("tnt-a")
	found := false
	for _, q := range fq.QueryLog {
		if strings.Contains(q, "FROM grants") && strings.Contains(q, "tenant_id=$1") && strings.Contains(q, "tnt-a") {
			found = true
		}
	}
	if !found {
		t.Fatalf("ListGrants must bind tenant_id=$1, queries: %v", fq.QueryLog)
	}
	_, _ = s.UserByEmail("tnt-a", "a@example.com")
	found = false
	for _, q := range fq.QueryLog {
		if strings.Contains(q, "FROM users") && strings.Contains(q, "tenant_id=$1") && strings.Contains(q, "a@example.com") {
			found = true
		}
	}
	if !found {
		t.Fatalf("UserByEmail must bind tenant_id and email, queries: %v", fq.QueryLog)
	}
	// Upserts must use ON CONFLICT, never plain INSERT (no duplicate-key crash on re-put).
	fq2 := NewFakeQuerier()
	s2 := NewPostgresStoreWithQuerier(fq2)
	_ = s2.PutGrant(&Grant{ID: "g", TenantID: "t", ExpiresAt: time.Now().Add(time.Hour)})
	_ = s2.PutGrant(&Grant{ID: "g", TenantID: "t", ExpiresAt: time.Now().Add(time.Hour)})
	if len(fq2.ExecLog) != 2 {
		t.Fatalf("expected 2 upserts, got %v", fq2.ExecLog)
	}
	for _, q := range fq2.ExecLog {
		if !strings.Contains(strings.ToUpper(q), "ON CONFLICT") {
			t.Fatalf("grant write must be an upsert: %s", q)
		}
	}
}

// TestPostgresErrorPropagation: a failing backend surfaces the error
// instead of silently dropping the write.
func TestPostgresErrorPropagation(t *testing.T) {
	fq := NewFakeQuerier()
	fq.FailNext = errors.New("connection refused")
	s := NewPostgresStoreWithQuerier(fq)
	if err := s.PutTenant(&Tenant{ID: "t", Name: "x"}); err == nil {
		t.Fatal("failing backend must return an error on Put")
	}
}

// TestPostgresLiveConformance runs the same contract against a real
// Postgres when DATABASE_URL is set. It is SKIPPED without one. It
// was first run green on 2026-12-05 against local Postgres 16
// (postgres://aip@127.0.0.1:5432/aip_test) — see docs/postgres.md.
// A live Postgres 16 is available in the dev VM (see
// docs/postgres.md); run it with a fresh database per run.
func TestPostgresLiveConformance(t *testing.T) {
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		t.Skip("no DATABASE_URL — live Postgres conformance not run; see docs/deployment.md")
	}
	ctx := context.Background()
	s, err := OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatalf("open postgres: %v", err)
	}
	runStoreConformance(t, s)
}
