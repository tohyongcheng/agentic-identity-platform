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

func TestNewAdaptersNotConfigured(t *testing.T) {
	for _, a := range []Adapter{
		&ModalAdapter{APIURL: "https://api.modal.com"},
		&VercelAdapter{APIURL: "https://api.vercel.com"},
		&CloudflareAdapter{APIURL: "https://api.cloudflare.com/client/v4"},
		&MicrosandboxAdapter{APIURL: "http://localhost:5555"},
	} {
		t.Run(a.Name(), func(t *testing.T) {
			if _, err := a.Create("s", "t", "i"); err == nil || !strings.Contains(err.Error(), "not configured") {
				t.Fatalf("unconfigured %s create must fail with 'not configured', got %v", a.Name(), err)
			}
			if err := a.Destroy("s"); err == nil || !strings.Contains(err.Error(), "not configured") {
				t.Fatalf("unconfigured %s destroy must fail, got %v", a.Name(), err)
			}
			if _, err := a.RouteEgress("s"); err == nil || !strings.Contains(err.Error(), "not configured") {
				t.Fatalf("unconfigured %s route must fail, got %v", a.Name(), err)
			}
			if _, err := a.Attest("s"); err == nil || !strings.Contains(err.Error(), "not configured") {
				t.Fatalf("unconfigured %s attest must fail, got %v", a.Name(), err)
			}
			if _, err := a.Observe("s"); err == nil || !strings.Contains(err.Error(), "not configured") {
				t.Fatalf("unconfigured %s observe must fail, got %v", a.Name(), err)
			}
			if err := a.InjectPlaceholder("s", "n", "p"); err == nil || !strings.Contains(err.Error(), "not configured") {
				t.Fatalf("unconfigured %s inject must fail, got %v", a.Name(), err)
			}
			// Profiles must be honest about the isolation model and
			// must not leak credentials.
			prof := a.Profile()
			if prof.Runtime == "" || prof.Isolation == "" || prof.EgressControl == "" {
				t.Fatalf("%s profile must describe runtime/isolation/egress: %+v", a.Name(), prof)
			}
		})
	}
}

func TestNewAdaptersConfigured(t *testing.T) {
	// Modal + Vercel: egress is network/firewall controlled, so
	// RouteEgress returns "" — no proxy URL to leak.
	for _, a := range []Adapter{
		&ModalAdapter{APIURL: "https://api.modal.com", APIKey: "modal_key"},
		&VercelAdapter{APIURL: "https://api.vercel.com", APIKey: "vercel_key"},
	} {
		t.Run(a.Name(), func(t *testing.T) {
			rt, err := a.Create("ses-9", "tnt", "img")
			if err != nil || !strings.Contains(rt, "ses-9") {
				t.Fatalf("configured create: %q %v", rt, err)
			}
			egress, err := a.RouteEgress("ses-9")
			if err != nil || egress != "" {
				t.Fatalf("%s route egress must be empty (network-controlled), got %q %v", a.Name(), egress, err)
			}
			if _, err := a.Attest("ses-9"); err != nil {
				t.Fatalf("attest: %v", err)
			}
			if err := a.Destroy("ses-9"); err != nil {
				t.Fatalf("destroy: %v", err)
			}
			if strings.Contains(a.Profile().Runtime+a.Profile().EgressControl, "_key") {
				t.Fatalf("%s profile must not leak the API key", a.Name())
			}
		})
	}
	// Cloudflare needs token + account id.
	cf := &CloudflareAdapter{APIURL: "https://api.cloudflare.com/client/v4", APIKey: "cf_key"}
	if _, err := cf.Create("s", "t", "i"); err == nil {
		t.Fatal("cloudflare without account id must fail")
	}
	cf.AccountID = "acct-1"
	if rt, err := cf.Create("ses-9", "tnt", "img"); err != nil || !strings.Contains(rt, "ses-9") {
		t.Fatalf("cloudflare create: %q %v", rt, err)
	}
	egress, err := cf.RouteEgress("ses-9")
	if err != nil || egress != "" {
		t.Fatalf("cloudflare route egress must be empty (Workers outbound handler), got %q %v", egress, err)
	}
	// Microsandbox: RouteEgress returns the configured proxy URL.
	t.Setenv("MICROSANDBOX_API_URL", "http://localhost:5555")
	t.Setenv("MICROSANDBOX_EGRESS_PROXY_URL", "http://proxy.local:8080")
	ms := NewMicrosandboxFromEnv()
	if rt, err := ms.Create("ses-9", "tnt", "img"); err != nil || !strings.Contains(rt, "ses-9") {
		t.Fatalf("microsandbox create: %q %v", rt, err)
	}
	egress, err = ms.RouteEgress("ses-9")
	if err != nil || egress != "http://proxy.local:8080" {
		t.Fatalf("microsandbox route egress must be the configured proxy, got %q %v", egress, err)
	}
}

func TestNewAdaptersFromEnv(t *testing.T) {
	t.Setenv("MODAL_API_KEY", "modal_key")
	t.Setenv("VERCEL_API_TOKEN", "vercel_key")
	t.Setenv("CLOUDFLARE_API_TOKEN", "cf_key")
	t.Setenv("CLOUDFLARE_ACCOUNT_ID", "acct-1")
	t.Setenv("MICROSANDBOX_API_URL", "http://ms.local:5555")
	if a := NewModalFromEnv(); a.APIKey != "modal_key" || a.APIURL != "https://api.modal.com" {
		t.Fatalf("modal env config wrong: %+v", a)
	}
	if a := NewVercelFromEnv(); a.APIKey != "vercel_key" || a.APIURL != "https://api.vercel.com" {
		t.Fatalf("vercel env config wrong: %+v", a)
	}
	if a := NewCloudflareFromEnv(); a.APIKey != "cf_key" || a.AccountID != "acct-1" {
		t.Fatalf("cloudflare env config wrong: %+v", a)
	}
	if a := NewMicrosandboxFromEnv(); a.APIURL != "http://ms.local:5555" {
		t.Fatalf("microsandbox env config wrong: %+v", a)
	}
}

func TestRegistryIncludesAllAdapters(t *testing.T) {
	r := NewRegistry(NewLocalAdapter(t.TempDir()), &NorthflankAdapter{}, &E2BAdapter{}, &DaytonaAdapter{},
		&ModalAdapter{}, &VercelAdapter{}, &CloudflareAdapter{}, &MicrosandboxAdapter{})
	for _, name := range []string{"local", "northflank", "e2b", "daytona", "modal", "vercel", "cloudflare", "microsandbox"} {
		if _, ok := r.Get(name); !ok {
			t.Fatalf("registry must include %s", name)
		}
	}
	if len(r.Profiles()) != 8 {
		t.Fatalf("expected 8 profiles, got %d", len(r.Profiles()))
	}
}
