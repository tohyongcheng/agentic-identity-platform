package main

import "testing"

func TestResolveAddr(t *testing.T) {
	cases := []struct {
		name     string
		mode     string
		addrFlag string
		port     string // $PORT, "" = unset
		want     string
	}{
		{"server default, no PORT", "server", "", "", ":8080"},
		{"server honours PORT", "server", "", "18086", ":18086"},
		{"server explicit addr wins over PORT", "server", ":9090", "18086", ":9090"},
		{"server non-numeric PORT falls back", "server", "", "not-a-port", ":8080"},
		{"local default, no PORT", "local", "", "", "127.0.0.1:8080"},
		{"local honours PORT on localhost only", "local", "", "18086", "127.0.0.1:18086"},
		{"local explicit addr wins over PORT", "local", "127.0.0.1:9090", "18086", "127.0.0.1:9090"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("PORT", tc.port)
			if got := resolveAddr(tc.mode, tc.addrFlag); got != tc.want {
				t.Fatalf("resolveAddr(%q, %q) with PORT=%q = %q, want %q",
					tc.mode, tc.addrFlag, tc.port, got, tc.want)
			}
		})
	}
}
