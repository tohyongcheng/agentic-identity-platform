// Command aipd is the laptop local daemon: a thin wrapper around the
// server in local mode. It binds to 127.0.0.1 only, uses the OS keychain
// where available, and can sync audit events to a team server when
// AIP_TEAM_SERVER is set (see docs/laptop.md).
//
// Usage: aipd serve [--addr 127.0.0.1:8080] [--data-dir ~/.aip/data]
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
)

func main() {
	if len(os.Args) < 2 || os.Args[1] != "serve" {
		fmt.Println("Usage: aipd serve [--addr 127.0.0.1:8080] [--data-dir ~/.aip/data]")
		fmt.Println("  aipd is the local daemon for developer laptops. It runs the same")
		fmt.Println("  API + UI as the team server, on localhost only.")
		os.Exit(1)
	}
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:8080", "listen address (localhost only in local mode)")
	dataDir := fs.String("data-dir", "", "data directory (default ~/.aip/data)")
	_ = fs.Parse(os.Args[2:])
	home, _ := os.UserHomeDir()
	if *dataDir == "" {
		*dataDir = filepath.Join(home, ".aip", "data")
	}
	// Build the server binary path: aipd is built alongside `server`
	// in the same module; prefer a sibling `server` binary, else run
	// via `go run` is not used in production — require the binary.
	serverBin := filepath.Join(filepath.Dir(os.Args[0]), "server")
	if _, err := os.Stat(serverBin); err != nil {
		// Fall back: assume `server` is on PATH.
		serverBin = "server"
	}
	cmd := exec.Command(serverBin, "--mode=local", "--addr="+*addr, "--data-dir="+*dataDir)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = append(os.Environ(), "AIP_MODE=local")
	log.Printf("aipd: starting local daemon on %s (data %s)", *addr, *dataDir)
	if err := cmd.Run(); err != nil {
		log.Fatalf("aipd: server exited: %v", err)
	}
}
