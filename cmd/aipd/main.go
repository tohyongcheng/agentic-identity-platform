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
	dataDir := fs.String("data-dir", os.Getenv("AIP_DATA_DIR"), "data directory (default ~/.aip/data, or $AIP_DATA_DIR)")
	_ = fs.Parse(os.Args[2:])
	home, _ := os.UserHomeDir()
	if *dataDir == "" {
		*dataDir = filepath.Join(home, ".aip", "data")
	}
	// Find the server binary: a sibling `server` (or `aip-server`) next
	// to this executable, resolved via os.Executable() so it works
	// regardless of how aipd was invoked. Fall back to PATH.
	exe, _ := os.Executable()
	dir := filepath.Dir(exe)
	serverBin := ""
	for _, name := range []string{"server", "aip-server"} {
		cand := filepath.Join(dir, name)
		if _, err := os.Stat(cand); err == nil {
			serverBin = cand
			break
		}
	}
	if serverBin == "" {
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
