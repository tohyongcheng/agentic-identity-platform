// Multi-replica behaviour tests (v1.3, spec §13): two server
// processes — here, two fully-wired brokers — against one shared
// Postgres prove that rate limits, revocations and cross-host
// attestation are enforced across replicas, not per replica.
// (Not Kubernetes: no cluster exists in this VM. The same shared
// backends are what the Helm deployment wires; see docs/ha.md.)
package multireplica

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/tohyongcheng/agentic-identity-platform/internal/api"
	"github.com/tohyongcheng/agentic-identity-platform/internal/attest"
	"github.com/tohyongcheng/agentic-identity-platform/internal/auth"
	"github.com/tohyongcheng/agentic-identity-platform/internal/broker"
	"github.com/tohyongcheng/agentic-identity-platform/internal/ratelimit"
	"github.com/tohyongcheng/agentic-identity-platform/internal/secrets"
	"github.com/tohyongcheng/agentic-identity-platform/internal/signals"
	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
	"github.com/tohyongcheng/agentic-identity-platform/internal/vault"
)

const testKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// liveDB opens the test Postgres and runs the full migration.
// It uses a dedicated aip_test_v13 database (derived from
// DATABASE_URL), not aip_test: these tests seed arbitrary rows,
// and the store conformance test requires a fresh aip_test.
// Skips when DATABASE_URL is unset. Callers must use unique IDs.
func liveDB(t *testing.T) (*sql.DB, string) {
	t.Helper()
	dsn := liveDSN(t)
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("open postgres: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db, dsn
}

// liveDSN derives the v1.3 live-test database (aip_test_v13) from
// DATABASE_URL, creating it when missing.
func liveDSN(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		t.Skip("no DATABASE_URL — live multi-replica test not run")
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatalf("parse DATABASE_URL: %v", err)
	}
	u.Path = "/aip_test_v13"
	admin, _ := url.Parse(dsn)
	admin.Path = "/postgres"
	adb, err := sql.Open("pgx", admin.String())
	if err != nil {
		t.Fatalf("open postgres admin db: %v", err)
	}
	defer adb.Close()
	if _, err := adb.Exec("CREATE DATABASE aip_test_v13"); err != nil && !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("create aip_test_v13: %v", err)
	}
	return u.String()
}

// replica is one fully-wired broker over a Postgres store: a
// second replica is a second broker over a second store handle to
// the same database.
type replica struct {
	br *broker.Broker
	db *store.PostgresStore
}

func newReplica(t *testing.T, dsn string, sqlDB *sql.DB, v *vault.Vault, suffix string) *replica {
	t.Helper()
	ctx := context.Background()
	st, err := store.OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatalf("open postgres store %s: %v", suffix, err)
	}
	br := &broker.Broker{
		DB: st, Vault: v,
		Providers: map[string]broker.Provider{"demo": broker.DemoProvider{}},
		Policies: func(tid string) []*store.Policy {
			return st.ListPolicies(tid)
		},
	}
	br.Secrets = secrets.NewRegistry("local", secrets.NewLocalVaultProvider(v))
	// Shared backends: the same Postgres pool both replicas use.
	br.RateLimiter = ratelimit.NewPostgresLimiter(sqlDB)
	br.Revocations = signals.NewSharedRevocationCache(signals.NewPostgresRevocationBackend(sqlDB))
	return &replica{br: br, db: st}
}

// seedReplicaData writes one tenant/user/agent/grant/connection/
// policy through r's store. IDs are suffixed so parallel runs do
// not collide. v is the shared vault: DEKs live in memory per
// vault instance (v0.4e), so the seed and both replicas must use
// the same one — a connection encrypted by another vault instance
// cannot be decrypted here.
func seedReplicaData(t *testing.T, r *replica, v *vault.Vault, suffix string, agentBurst int) {
	t.Helper()
	now := time.Now()
	tnt := "tnt-" + suffix
	if err := r.db.PutTenant(&store.Tenant{ID: tnt, Name: "Acme " + suffix, Slug: "acme-" + suffix}); err != nil {
		t.Fatal(err)
	}
	if err := r.db.PutUser(&store.User{ID: "usr-" + suffix, TenantID: tnt, Email: "user-" + suffix + "@acme.example", Role: store.RoleUser}); err != nil {
		t.Fatal(err)
	}
	if err := r.db.PutAgent(&store.Agent{ID: "agt-" + suffix, TenantID: tnt, Name: "agent", SPIFFEID: "spiffe://acme.example/agents/" + suffix, OwnerUserID: "usr-" + suffix}); err != nil {
		t.Fatal(err)
	}
	if err := r.db.PutGrant(&store.Grant{ID: "grt-" + suffix, TenantID: tnt, UserID: "usr-" + suffix, AgentID: "agt-" + suffix, PermissionSet: "Read GitHub", Permissions: []string{"repo:read"}, Services: []string{"api.github.com"}, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := r.db.PutSession(&store.Session{ID: "ses-" + suffix, AgentID: "agt-" + suffix, TenantID: tnt, UserID: "usr-" + suffix, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	enc, _ := v.EncryptRefresh(tnt, "SECRET-REFRESH-"+suffix)
	if err := r.db.PutConnection(&store.Connection{ID: "con-" + suffix, TenantID: tnt, UserID: "usr-" + suffix, Provider: "demo", EncryptedRefresh: enc, KeyID: v.KeyID(), Scopes: []string{"repo:read"}}); err != nil {
		t.Fatal(err)
	}
	pol := &store.Policy{ID: "pol-" + suffix, TenantID: tnt, Name: "p", AllowedTools: []string{"http.fetch"}, AllowedHosts: []string{"api.github.com"}, Enabled: true}
	if agentBurst > 0 {
		pol.RateLimitPerMinute = 60
		pol.RateLimitBurst = agentBurst
	}
	if err := r.db.PutPolicy(pol); err != nil {
		t.Fatal(err)
	}
}

func exchange(t *testing.T, br *broker.Broker, suffix string) error {
	t.Helper()
	_, err := br.Exchange(broker.ExchangeRequest{
		AgentID: "agt-" + suffix, SessionID: "ses-" + suffix,
		GrantID: "grt-" + suffix, Audience: "api.github.com", Tool: "http.fetch",
	})
	return err
}

// TestTwoReplicasShareRateLimit: burst 3 allows exactly 3
// exchanges in total across two replicas, not 3 per replica.
func TestTwoReplicasShareRateLimit(t *testing.T) {
	sqlDB, dsn := liveDB(t)
	suffix := fmt.Sprintf("rl-%d", time.Now().UnixNano())
	v, err := vault.New(testKey)
	if err != nil {
		t.Fatal(err)
	}
	a := newReplica(t, dsn, sqlDB, v, suffix+"-a")
	b := newReplica(t, dsn, sqlDB, v, suffix+"-b")
	seedReplicaData(t, a, v, suffix, 3)

	// 3 allowed (2 on A, 1 on B), the 4th — on either replica —
	// is denied by the shared bucket.
	if err := exchange(t, a.br, suffix); err != nil {
		t.Fatalf("exchange 1 on A: %v", err)
	}
	if err := exchange(t, a.br, suffix); err != nil {
		t.Fatalf("exchange 2 on A: %v", err)
	}
	if err := exchange(t, b.br, suffix); err != nil {
		t.Fatalf("exchange 3 on B: %v", err)
	}
	if err := exchange(t, b.br, suffix); err == nil {
		t.Fatalf("4th exchange on B allowed: shared bucket did not limit across replicas")
	} else if !isRateLimit(err) {
		t.Fatalf("4th exchange error = %v, want a rate-limit error", err)
	}
	if err := exchange(t, a.br, suffix); err == nil {
		t.Fatalf("5th exchange on A allowed after B hit the ceiling")
	}
}

func isRateLimit(err error) bool {
	var rl *broker.RateLimitError
	return err != nil && errors.As(err, &rl)
}

// TestTwoReplicasShareRevocation: a grant revoked on replica A is
// denied on replica B — through the shared revocation cache, not
// just the shared grant row (B's broker consults the cache even
// when its own store read would still show the grant live; the
// in-memory variant below proves that path in isolation).
func TestTwoReplicasShareRevocation(t *testing.T) {
	sqlDB, dsn := liveDB(t)
	suffix := fmt.Sprintf("rv-%d", time.Now().UnixNano())
	v, err := vault.New(testKey)
	if err != nil {
		t.Fatal(err)
	}
	a := newReplica(t, dsn, sqlDB, v, suffix+"-a")
	b := newReplica(t, dsn, sqlDB, v, suffix+"-b")
	seedReplicaData(t, a, v, suffix, 0)

	if err := exchange(t, b.br, suffix); err != nil {
		t.Fatalf("exchange on B before revoke: %v", err)
	}
	if _, err := a.br.Revoke("grant", "grt-"+suffix, "test revoke"); err != nil {
		t.Fatalf("revoke on A: %v", err)
	}
	if err := exchange(t, b.br, suffix); err == nil {
		t.Fatalf("exchange on B allowed after revoke on A")
	}
}

// TestRevocationCacheDeniesWithoutStoreSync: two brokers over
// separate in-memory stores (seeded identically) plus one shared
// Postgres revocation cache. A revoke on A denies on B even though
// B's own store still shows the grant live — this is the cache
// doing the work, not the store.
func TestRevocationCacheDeniesWithoutStoreSync(t *testing.T) {
	sqlDB, _ := liveDB(t)
	suffix := fmt.Sprintf("rc-%d", time.Now().UnixNano())
	shared := signals.NewSharedRevocationCache(signals.NewPostgresRevocationBackend(sqlDB))

	mkBroker := func() (*broker.Broker, *store.DB) {
		db := store.New("")
		now := time.Now()
		tnt := "tnt-" + suffix
		_ = db.PutTenant(&store.Tenant{ID: tnt, Name: "Acme"})
		_ = db.PutUser(&store.User{ID: "usr-" + suffix, TenantID: tnt, Email: "u@acme.example", Role: store.RoleUser})
		_ = db.PutAgent(&store.Agent{ID: "agt-" + suffix, TenantID: tnt, Name: "agent", SPIFFEID: "spiffe://acme.example/agents/" + suffix})
		_ = db.PutGrant(&store.Grant{ID: "grt-" + suffix, TenantID: tnt, UserID: "usr-" + suffix, AgentID: "agt-" + suffix, PermissionSet: "Read GitHub", Permissions: []string{"repo:read"}, Services: []string{"api.github.com"}, ExpiresAt: now.Add(time.Hour)})
		_ = db.PutSession(&store.Session{ID: "ses-" + suffix, AgentID: "agt-" + suffix, TenantID: tnt, UserID: "usr-" + suffix, ExpiresAt: now.Add(time.Hour)})
		v, _ := vault.New(testKey)
		enc, _ := v.EncryptRefresh(tnt, "SECRET-"+suffix)
		_ = db.PutConnection(&store.Connection{ID: "con-" + suffix, TenantID: tnt, UserID: "usr-" + suffix, Provider: "demo", EncryptedRefresh: enc, KeyID: v.KeyID()})
		_ = db.PutPolicy(&store.Policy{ID: "pol-" + suffix, TenantID: tnt, Name: "p", AllowedTools: []string{"http.fetch"}, AllowedHosts: []string{"api.github.com"}, Enabled: true})
		br := &broker.Broker{
			DB: db, Vault: v,
			Providers: map[string]broker.Provider{"demo": broker.DemoProvider{}},
			Policies:  func(tid string) []*store.Policy { return db.ListPolicies(tid) },
		}
		br.Secrets = secrets.NewRegistry("local", secrets.NewLocalVaultProvider(v))
		br.Revocations = shared
		return br, db
	}
	brA, _ := mkBroker()
	brB, dbB := mkBroker()

	if err := exchange(t, brB, suffix); err != nil {
		t.Fatalf("exchange on B before revoke: %v", err)
	}
	if _, err := brA.Revoke("grant", "grt-"+suffix, "test revoke"); err != nil {
		t.Fatalf("revoke on A: %v", err)
	}
	// B's own store still shows the grant live — the cache must
	// be what denies.
	if g, ok := dbB.Grant("grt-" + suffix); !ok || g.Revoked {
		t.Fatalf("test setup broken: B's store already shows the grant revoked (want it live)")
	}
	if err := exchange(t, brB, suffix); err == nil {
		t.Fatalf("exchange on B allowed after revoke on A: shared revocation cache did not deny")
	}
}

// TestCrossHostAttestationViaPeer: server B attests a hop that
// runs on B's host; server A's broker verifies the chain through
// the HTTP peer attestor. A wrong peer token denies the exchange.
func TestCrossHostAttestationViaPeer(t *testing.T) {
	// Peer server B: LocalAttestor + peer token, real HTTP.
	v, _ := vault.New(testKey)
	dbB := store.New("")
	now := time.Now()
	tnt := "tnt-peer"
	_ = dbB.PutTenant(&store.Tenant{ID: tnt, Name: "Acme"})
	_ = dbB.PutUser(&store.User{ID: "usr-peer", TenantID: tnt, Email: "u@acme.example", Role: store.RoleUser})
	_ = dbB.PutAgent(&store.Agent{ID: "agt-child", TenantID: tnt, Name: "child", SPIFFEID: "spiffe://acme.example/agents/child"})
	srvB := &api.Server{
		DB: dbB, Vault: v, Attestor: attest.LocalAttestor{},
		Sessions:        auth.NewSessionManager("test-session-secret"),
		AttestPeerToken: "peer-token-123",
		DevLoginEnabled: true, Mode: "server",
	}
	muxB := http.NewServeMux()
	srvB.Routes(muxB)
	peer := httptest.NewServer(muxB)
	defer peer.Close()

	// Replica A: LocalAttestor for local hops, HTTP peer attestor
	// for the child hop, whose agent record points at B.
	dbA := store.New("")
	_ = dbA.PutTenant(&store.Tenant{ID: tnt, Name: "Acme"})
	_ = dbA.PutUser(&store.User{ID: "usr-peer", TenantID: tnt, Email: "u@acme.example", Role: store.RoleUser})
	_ = dbA.PutAgent(&store.Agent{ID: "agt-root", TenantID: tnt, Name: "root", SPIFFEID: "spiffe://acme.example/agents/root"})
	_ = dbA.PutAgent(&store.Agent{ID: "agt-child", TenantID: tnt, Name: "child", SPIFFEID: "spiffe://acme.example/agents/child", AttestEndpoint: peer.URL})
	_ = dbA.PutAgent(&store.Agent{ID: "agt-leaf", TenantID: tnt, Name: "leaf", SPIFFEID: "spiffe://acme.example/agents/leaf"})
	mkGrant := func(id, agent string) {
		_ = dbA.PutGrant(&store.Grant{ID: id, TenantID: tnt, UserID: "usr-peer", AgentID: agent, PermissionSet: "ps", Permissions: []string{"read"}, Services: []string{"api.github.com"}, ExpiresAt: now.Add(time.Hour)})
	}
	mkGrant("grt-root", "agt-root")
	mkGrant("grt-child", "agt-child")
	mkGrant("grt-leaf", "agt-leaf")
	_ = dbA.PutSession(&store.Session{ID: "ses-peer", AgentID: "agt-leaf", TenantID: tnt, UserID: "usr-peer", ExpiresAt: now.Add(time.Hour)})
	enc, _ := v.EncryptRefresh(tnt, "SECRET-peer")
	_ = dbA.PutConnection(&store.Connection{ID: "con-peer", TenantID: tnt, UserID: "usr-peer", Provider: "demo", EncryptedRefresh: enc, KeyID: v.KeyID()})
	_ = dbA.PutPolicy(&store.Policy{ID: "pol-peer", TenantID: tnt, Name: "p", AllowedTools: []string{"http.fetch"}, AllowedHosts: []string{"api.github.com"}, Enabled: true})

	mkBrokerA := func(token string) *broker.Broker {
		br := &broker.Broker{
			DB: dbA, Vault: v,
			Providers: map[string]broker.Provider{"demo": broker.DemoProvider{}},
			Policies:  func(tid string) []*store.Policy { return dbA.ListPolicies(tid) },
			Attestor:  attest.LocalAttestor{},
		}
		br.Secrets = secrets.NewRegistry("local", secrets.NewLocalVaultProvider(v))
		if token != "" {
			br.RemoteAttestor = attest.NewHTTPPeerAttestor(token)
		}
		return br
	}

	// Good token: the cross-host chain verifies and exchanges.
	brA := mkBrokerA("peer-token-123")
	if _, err := brA.Exchange(broker.ExchangeRequest{
		AgentID: "agt-leaf", SessionID: "ses-peer", GrantID: "grt-leaf",
		Audience: "api.github.com", Tool: "http.fetch",
		ActChain: []string{"agt-root", "agt-child", "agt-leaf"},
	}); err != nil {
		t.Fatalf("cross-host exchange with good peer token: %v", err)
	}
	// Wrong token: the peer refuses, the chain is refused.
	brBad := mkBrokerA("wrong-token")
	if _, err := brBad.Exchange(broker.ExchangeRequest{
		AgentID: "agt-leaf", SessionID: "ses-peer", GrantID: "grt-leaf",
		Audience: "api.github.com", Tool: "http.fetch",
		ActChain: []string{"agt-root", "agt-child", "agt-leaf"},
	}); err == nil {
		t.Fatalf("cross-host exchange with wrong peer token allowed")
	}
	// No remote attestor at all: the cross-host hop is refused.
	brNone := mkBrokerA("")
	if _, err := brNone.Exchange(broker.ExchangeRequest{
		AgentID: "agt-leaf", SessionID: "ses-peer", GrantID: "grt-leaf",
		Audience: "api.github.com", Tool: "http.fetch",
		ActChain: []string{"agt-root", "agt-child", "agt-leaf"},
	}); err == nil {
		t.Fatalf("cross-host exchange with no remote attestor allowed")
	}
}
