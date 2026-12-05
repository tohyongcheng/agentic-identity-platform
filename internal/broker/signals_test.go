package broker

import (
	"context"
	"testing"
	"time"

	"github.com/tohyongcheng/agentic-identity-platform/internal/signals"
	"github.com/tohyongcheng/agentic-identity-platform/internal/store"
	"github.com/tohyongcheng/agentic-identity-platform/internal/vault"
)

// TestRevokeTransmitsSignal proves a broker Revoke fans a CAEP
// event out through the hub: the revocation cache records it, and
// the hub latency stats record the propagation.
func TestRevokeTransmitsSignal(t *testing.T) {
	v, _ := vault.New("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	db := store.New("")
	now := time.Now()
	db.Tenants["tnt"] = &store.Tenant{ID: "tnt", Name: "Acme"}
	db.Agents["agt"] = &store.Agent{ID: "agt", TenantID: "tnt", SPIFFEID: "spiffe://acme.example/agents/x"}
	db.Grants["grt"] = &store.Grant{ID: "grt", TenantID: "tnt", UserID: "usr1", AgentID: "agt", PermissionSet: "Read", Services: []string{"api.github.com"}, ExpiresAt: now.Add(time.Hour)}
	db.Sessions["ses"] = &store.Session{ID: "ses", AgentID: "agt", TenantID: "tnt", UserID: "usr1", ExpiresAt: now.Add(time.Hour)}

	hub := &signals.Hub{}
	cache := signals.NewRevocationCache()
	hub.AddConsumer(cache)
	br := &Broker{DB: db, Vault: v, Policies: func(string) []*store.Policy { return nil }, Signals: hub}

	n, err := br.Revoke("grant", "grt", "test revoke")
	if err != nil || n != 1 {
		t.Fatalf("Revoke = %d, %v", n, err)
	}
	if !cache.Revoked("grant", "grt") {
		t.Fatal("revocation cache must record the signalled grant")
	}
	st := hub.Stats()
	if st.Count == 0 {
		t.Fatal("hub latency stats must record the signal delivery")
	}
	if st.OverTarget != 0 {
		t.Fatalf("in-process propagation over target: %+v", st)
	}

	// Session revoke emits the session-revoked event type.
	n, err = br.Revoke("session", "ses", "test kill")
	if err != nil || n != 1 {
		t.Fatalf("Revoke session = %d, %v", n, err)
	}
	if !cache.Revoked("session", "ses") {
		t.Fatal("revocation cache must record the signalled session")
	}
	evs := hub.Recent()
	if len(evs) < 2 || evs[0].Type != signals.EventSessionRevoked {
		t.Fatalf("recent events = %+v", evs)
	}
}

// TestRevokeFromSignalDoesNotRetransmit proves inbound signals do
// not echo: RevokeFromSignal performs the state change and emits no
// further signal through the hub.
func TestRevokeFromSignalDoesNotRetransmit(t *testing.T) {
	v, _ := vault.New("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	db := store.New("")
	now := time.Now()
	db.Tenants["tnt"] = &store.Tenant{ID: "tnt", Name: "Acme"}
	db.Agents["agt"] = &store.Agent{ID: "agt", TenantID: "tnt", SPIFFEID: "spiffe://acme.example/agents/x"}
	db.Grants["grt1"] = &store.Grant{ID: "grt1", TenantID: "tnt", UserID: "usr1", AgentID: "agt", PermissionSet: "Read", Services: []string{"api.github.com"}, ExpiresAt: now.Add(time.Hour)}
	db.Grants["grt2"] = &store.Grant{ID: "grt2", TenantID: "tnt", UserID: "usr1", AgentID: "agt", PermissionSet: "Read", Services: []string{"api.github.com"}, ExpiresAt: now.Add(time.Hour)}

	hub := &signals.Hub{}
	deliveries := 0
	hub.AddConsumer(signals.FuncConsumer{ConsumerName: "counter", Fn: func(_ context.Context, ev signals.Event) error {
		deliveries++
		return nil
	}})
	br := &Broker{DB: db, Vault: v, Policies: func(string) []*store.Policy { return nil }, Signals: hub}

	if _, err := br.Revoke("grant", "grt1", "outbound"); err != nil {
		t.Fatal(err)
	}
	if deliveries != 1 {
		t.Fatalf("outbound revoke delivered %d signals, want 1", deliveries)
	}
	// Inbound signal for grt2: state change, no re-transmission.
	n, err := br.RevokeFromSignal("grant", "grt2", "inbound signal")
	if err != nil || n != 1 {
		t.Fatalf("RevokeFromSignal = %d, %v", n, err)
	}
	if deliveries != 1 {
		t.Fatalf("inbound revoke re-transmitted: %d deliveries, want 1", deliveries)
	}
	if g, _ := db.Grant("grt2"); !g.Revoked {
		t.Fatal("grt2 must be revoked by the inbound signal")
	}
}

// TestRevokeWithoutHub is the v0.4c behaviour: no hub, no signal,
// revoke still works.
func TestRevokeWithoutHub(t *testing.T) {
	v, _ := vault.New("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	db := store.New("")
	now := time.Now()
	db.Tenants["tnt"] = &store.Tenant{ID: "tnt", Name: "Acme"}
	db.Grants["grt"] = &store.Grant{ID: "grt", TenantID: "tnt", UserID: "usr1", AgentID: "agt", PermissionSet: "Read", Services: []string{"api.github.com"}, ExpiresAt: now.Add(time.Hour)}
	br := &Broker{DB: db, Vault: v, Policies: func(string) []*store.Policy { return nil }}
	if n, err := br.Revoke("grant", "grt", "no hub"); err != nil || n != 1 {
		t.Fatalf("Revoke without hub = %d, %v", n, err)
	}
}
