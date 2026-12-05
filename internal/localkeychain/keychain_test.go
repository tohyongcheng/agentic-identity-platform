package localkeychain

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNewReportsABackend(t *testing.T) {
	s := New(t.TempDir())
	if s.Backend == "" {
		t.Fatal("backend must be reported")
	}
	switch s.Backend {
	case "macos-keychain", "secret-service", "encrypted-file":
	default:
		t.Fatalf("unknown backend %q", s.Backend)
	}
	if s.Status() == "" || !strings.Contains(s.Status(), s.Backend) {
		t.Fatalf("status must name the backend, got %q", s.Status())
	}
	// Honesty: v0.1 must not claim Secure Enclave / TPM backing it
	// cannot prove.
	if strings.Contains(s.Status(), "Secure Enclave-backed") {
		t.Fatalf("status must not claim Secure Enclave backing: %q", s.Status())
	}
}

func TestFileKeyRoundTripAndPermissions(t *testing.T) {
	dir := t.TempDir()
	s := &Store{Backend: "encrypted-file", Dir: dir}
	k1, err := s.GetOrCreateMasterKey()
	if err != nil || len(k1) != 32 {
		t.Fatalf("master key: %v len=%d", err, len(k1))
	}
	k2, err := s.GetOrCreateMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	if string(k1) != string(k2) {
		t.Fatal("second call must return the same master key")
	}
	// The key file must be 0600.
	st, err := os.Stat(filepath.Join(dir, "master.key.enc"))
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("master key file must be 0600, got %o", st.Mode().Perm())
	}
}

func TestSealIsNonDeterministic(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	a, err := Seal(key, []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := Seal(key, []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatal("Seal must use a random nonce — two seals must differ")
	}
	if a == "hello" {
		t.Fatal("Seal output must not be plaintext")
	}
}
