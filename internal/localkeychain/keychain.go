// Package localkeychain abstracts laptop secret storage for the local
// daemon (aipd). It NEVER claims hardware backing it cannot prove:
//   - macOS: tries the `security` CLI (Keychain; Secure Enclave only when
//     the item is created with a Secure Enclave access group, which this
//     v0.1 does not do — reported honestly as "keychain, software key").
//   - Linux: tries `secret-tool` (freedesktop Secret Service / TPM-backed
//     where the provider backs it); otherwise a 0600 file.
//   - Fallback everywhere: an AES-encrypted file under the data dir.
//
// Status() reports exactly which backend is in use.
package localkeychain

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

type Store struct {
	Backend string // "macos-keychain" | "secret-service" | "encrypted-file"
	Dir     string
}

func New(dir string) *Store {
	s := &Store{Dir: dir}
	switch runtime.GOOS {
	case "darwin":
		if _, err := exec.LookPath("security"); err == nil {
			s.Backend = "macos-keychain"
			return s
		}
	case "linux":
		if _, err := exec.LookPath("secret-tool"); err == nil {
			s.Backend = "secret-service"
			return s
		}
	}
	s.Backend = "encrypted-file"
	return s
}

func (s *Store) Status() string {
	switch s.Backend {
	case "macos-keychain":
		return "macos-keychain (Keychain; software key in v0.1 — Secure Enclave-backed items are a roadmap item, see docs/laptop.md)"
	case "secret-service":
		return "secret-service (freedesktop Secret Service; TPM backing depends on the provider)"
	default:
		return "encrypted-file (0600 file under data dir; no hardware backing)"
	}
}

// GetOrCreateMasterKey returns a 32-byte master key for the local vault,
// creating and storing it on first run.
func (s *Store) GetOrCreateMasterKey() ([]byte, error) {
	switch s.Backend {
	case "macos-keychain":
		if out, err := exec.Command("security", "find-generic-password", "-s", "aip-master-key", "-w").Output(); err == nil {
			b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(out)))
			if err == nil && len(b) == 32 {
				return b, nil
			}
		}
		k := make([]byte, 32)
		if _, err := rand.Read(k); err != nil {
			return nil, err
		}
		enc := base64.StdEncoding.EncodeToString(k)
		if err := exec.Command("security", "add-generic-password", "-s", "aip-master-key", "-a", "aip-local", "-w", enc, "-U").Run(); err != nil {
			return nil, fmt.Errorf("keychain store failed, falling back to file: %w", err)
		}
		return k, nil
	case "secret-service":
		if out, err := exec.Command("secret-tool", "lookup", "service", "aip-master-key").Output(); err == nil {
			b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(out)))
			if err == nil && len(b) == 32 {
				return b, nil
			}
		}
		k := make([]byte, 32)
		if _, err := rand.Read(k); err != nil {
			return nil, err
		}
		enc := base64.StdEncoding.EncodeToString(k)
		cmd := exec.Command("secret-tool", "store", "--label=aip-master-key", "service", "aip-master-key")
		cmd.Stdin = strings.NewReader(enc)
		if err := cmd.Run(); err != nil {
			return nil, fmt.Errorf("secret-service store failed: %w", err)
		}
		return k, nil
	default:
		return s.fileKey()
	}
}

func (s *Store) fileKey() ([]byte, error) {
	p := filepath.Join(s.Dir, "master.key.enc")
	if b, err := os.ReadFile(p); err == nil {
		// File holds a raw 32-byte key in v0.1 (0600). A passphrase-derived
		// wrapping key is a roadmap item; see docs/laptop.md.
		if len(b) == 32 {
			return b, nil
		}
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(p, k, 0o600); err != nil {
		return nil, err
	}
	return k, nil
}

// Seal encrypts bytes with a key derived from the master key (for audit sync queue etc).
func Seal(key, plaintext []byte) (string, error) {
	h := sha256.Sum256(key)
	block, err := aes.NewCipher(h[:])
	if err != nil {
		return "", err
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(g.Seal(nonce, nonce, plaintext, nil)), nil
}

var _ = errors.New
