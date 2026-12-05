package adapters

import (
	"os"
	"strings"
	"testing"
)

func TestLocalAdapterLifecycle(t *testing.T) {
	base := t.TempDir()
	a := NewLocalAdapter(base)
	if a.Name() != "local" {
		t.Fatalf("name: %q", a.Name())
	}
	prof := a.Profile()
	if prof.Attestation != "none" || !strings.Contains(prof.BypassRisk, "high") {
		t.Fatalf("local profile must honestly say no attestation / high bypass risk: %+v", prof)
	}
	rt, err := a.Create("ses-1", "tnt", "img")
	if err != nil || rt == "" {
		t.Fatalf("create: %v", err)
	}
	if err := a.InjectPlaceholder("ses-1", "OA_CRED", "oa_cred_demo_xxx"); err != nil {
		t.Fatalf("inject: %v", err)
	}
	if b, err := os.ReadFile(base + "/ses-1/OA_CRED"); err != nil || string(b) != "oa_cred_demo_xxx" {
		t.Fatalf("placeholder file: %q %v", b, err)
	}
	entries, err := a.Observe("ses-1")
	if err != nil || len(entries) == 0 {
		t.Fatalf("observe: %v %v", entries, err)
	}
	if _, err := a.Attest("ses-1"); err != nil {
		t.Fatalf("attest: %v", err)
	}
	if err := a.Destroy("ses-1"); err != nil {
		t.Fatalf("destroy: %v", err)
	}
	if _, err := os.Stat(base + "/ses-1"); !os.IsNotExist(err) {
		t.Fatal("destroy must wipe the session dir")
	}
	// Observe after destroy must fail.
	if _, err := a.Observe("ses-1"); err == nil {
		t.Fatal("observe after destroy must fail")
	}
}

func TestNorthflankNotConfigured(t *testing.T) {
	a := &NorthflankAdapter{}
	for _, fn := range []struct {
		name string
		call func() error
	}{
		{"create", func() error { _, err := a.Create("s", "t", "i"); return err }},
		{"destroy", func() error { return a.Destroy("s") }},
		{"attest", func() error { _, err := a.Attest("s"); return err }},
		{"route", func() error { _, err := a.RouteEgress("s"); return err }},
		{"observe", func() error { _, err := a.Observe("s"); return err }},
		{"inject", func() error { return a.InjectPlaceholder("s", "n", "p") }},
	} {
		t.Run(fn.name, func(t *testing.T) {
			if err := fn.call(); err == nil || !strings.Contains(err.Error(), "not configured") {
				t.Fatalf("unconfigured northflank must fail with 'not configured', got %v", err)
			}
		})
	}
}

func TestNorthflankConfigured(t *testing.T) {
	a := &NorthflankAdapter{APIURL: "https://api.northflank.example", EgressProxyURL: "https://egress.example:8080", APIToken: "tok"}
	rt, err := a.Create("ses-9", "tnt", "img")
	if err != nil || !strings.Contains(rt, "ses-9") {
		t.Fatalf("configured create: %q %v", rt, err)
	}
	egress, err := a.RouteEgress("ses-9")
	if err != nil || egress != "https://egress.example:8080" {
		t.Fatalf("route egress: %q %v", egress, err)
	}
	if _, err := a.Attest("ses-9"); err != nil {
		t.Fatalf("attest: %v", err)
	}
	if err := a.Destroy("ses-9"); err != nil {
		t.Fatalf("destroy: %v", err)
	}
	// Token must not appear in the profile or any returned string.
	prof := a.Profile()
	if strings.Contains(prof.Runtime+prof.EgressControl, "tok") {
		t.Fatal("adapter profile must not leak the API token")
	}
}

func TestRegistryUnknownAdapter(t *testing.T) {
	r := NewRegistry(NewLocalAdapter(t.TempDir()), &NorthflankAdapter{})
	if _, ok := r.Get("e2b"); ok {
		t.Fatal("unknown adapter must not be found")
	}
	if _, ok := r.Get("local"); !ok {
		t.Fatal("local adapter must be registered")
	}
	if _, ok := r.Get("northflank"); !ok {
		t.Fatal("northflank adapter must be registered")
	}
	if len(r.Profiles()) != 2 {
		t.Fatalf("expected 2 profiles, got %d", len(r.Profiles()))
	}
	names := r.Names()
	if len(names) != 2 {
		t.Fatalf("expected 2 names, got %v", names)
	}
}

func TestNorthflankFromEnv(t *testing.T) {
	t.Setenv("NORTHFLANK_API_URL", "https://api.example")
	t.Setenv("NORTHFLANK_EGRESS_PROXY_URL", "https://egress.example")
	t.Setenv("NORTHFLANK_API_TOKEN", "secret-token")
	a := NewNorthflankFromEnv()
	if a.APIURL == "" || a.EgressProxyURL == "" || a.APIToken != "secret-token" {
		t.Fatalf("env config not picked up: %+v", a)
	}
}

func TestE2BNotConfigured(t *testing.T) {
	a := &E2BAdapter{APIURL: "https://api.e2b.dev"}
	for _, fn := range []struct {
		name string
		call func() error
	}{
		{"create", func() error { _, err := a.Create("s", "t", "i"); return err }},
		{"destroy", func() error { return a.Destroy("s") }},
		{"attest", func() error { _, err := a.Attest("s"); return err }},
		{"route", func() error { _, err := a.RouteEgress("s"); return err }},
		{"observe", func() error { _, err := a.Observe("s"); return err }},
		{"inject", func() error { return a.InjectPlaceholder("s", "n", "p") }},
	} {
		t.Run(fn.name, func(t *testing.T) {
			if err := fn.call(); err == nil || !strings.Contains(err.Error(), "not configured") {
				t.Fatalf("unconfigured e2b must fail with 'not configured', got %v", err)
			}
		})
	}
}

func TestE2BConfigured(t *testing.T) {
	a := &E2BAdapter{APIURL: "https://api.e2b.dev", APIKey: "e2b_key"}
	rt, err := a.Create("ses-9", "tnt", "img")
	if err != nil || !strings.Contains(rt, "ses-9") {
		t.Fatalf("configured create: %q %v", rt, err)
	}
	// E2B egress is sandbox-network controlled, not a proxy URL.
	egress, err := a.RouteEgress("ses-9")
	if err != nil || egress != "" {
		t.Fatalf("e2b route egress must be empty (network-controlled), got %q %v", egress, err)
	}
	if _, err := a.Attest("ses-9"); err != nil {
		t.Fatalf("attest: %v", err)
	}
	if err := a.Destroy("ses-9"); err != nil {
		t.Fatalf("destroy: %v", err)
	}
	if strings.Contains(a.Profile().Runtime+a.Profile().EgressControl, "e2b_key") {
		t.Fatal("adapter profile must not leak the API key")
	}
}

func TestDaytonaNotConfigured(t *testing.T) {
	a := &DaytonaAdapter{APIURL: "https://app.daytona.io/api"}
	for _, fn := range []struct {
		name string
		call func() error
	}{
		{"create", func() error { _, err := a.Create("s", "t", "i"); return err }},
		{"destroy", func() error { return a.Destroy("s") }},
		{"attest", func() error { _, err := a.Attest("s"); return err }},
		{"route", func() error { _, err := a.RouteEgress("s"); return err }},
		{"observe", func() error { _, err := a.Observe("s"); return err }},
		{"inject", func() error { return a.InjectPlaceholder("s", "n", "p") }},
	} {
		t.Run(fn.name, func(t *testing.T) {
			if err := fn.call(); err == nil || !strings.Contains(err.Error(), "not configured") {
				t.Fatalf("unconfigured daytona must fail with 'not configured', got %v", err)
			}
		})
	}
}

func TestDaytonaConfigured(t *testing.T) {
	a := &DaytonaAdapter{APIURL: "https://app.daytona.io/api", APIKey: "dt_key", OutboundProxyURL: "https://proxy.example:8080"}
	rt, err := a.Create("ses-9", "tnt", "img")
	if err != nil || !strings.Contains(rt, "ses-9") {
		t.Fatalf("configured create: %q %v", rt, err)
	}
	egress, err := a.RouteEgress("ses-9")
	if err != nil || egress != "https://proxy.example:8080" {
		t.Fatalf("daytona route egress must return the outbound proxy, got %q %v", egress, err)
	}
	if _, err := a.Attest("ses-9"); err != nil {
		t.Fatalf("attest: %v", err)
	}
	if err := a.Destroy("ses-9"); err != nil {
		t.Fatalf("destroy: %v", err)
	}
	// Without an outbound proxy configured, RouteEgress is empty.
	a2 := &DaytonaAdapter{APIURL: "https://app.daytona.io/api", APIKey: "dt_key"}
	egress, err = a2.RouteEgress("ses-9")
	if err != nil || egress != "" {
		t.Fatalf("daytona without proxy must return empty egress, got %q %v", egress, err)
	}
}

func TestE2BDaytonaFromEnv(t *testing.T) {
	t.Setenv("E2B_API_KEY", "e2b_key")
	t.Setenv("DAYTONA_API_KEY", "dt_key")
	t.Setenv("DAYTONA_OUTBOUND_PROXY_URL", "https://proxy.example")
	if a := NewE2BFromEnv(); a.APIKey != "e2b_key" || a.APIURL != "https://api.e2b.dev" {
		t.Fatalf("e2b env config wrong: %+v", a)
	}
	if a := NewDaytonaFromEnv(); a.APIKey != "dt_key" || a.OutboundProxyURL != "https://proxy.example" {
		t.Fatalf("daytona env config wrong: %+v", a)
	}
}

func TestRegistryIncludesE2BDaytona(t *testing.T) {
	r := NewRegistry(NewLocalAdapter(t.TempDir()), &NorthflankAdapter{}, &E2BAdapter{}, &DaytonaAdapter{})
	for _, name := range []string{"local", "northflank", "e2b", "daytona"} {
		if _, ok := r.Get(name); !ok {
			t.Fatalf("registry must include %s", name)
		}
	}
	if len(r.Profiles()) != 4 {
		t.Fatalf("expected 4 profiles, got %d", len(r.Profiles()))
	}
}
