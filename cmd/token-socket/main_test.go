package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCookieFromJarHttpOnly(t *testing.T) {
	// As curl writes it: HttpOnly cookies are prefixed "#HttpOnly_"
	// — they are real cookies, not comments.
	jar := "# Netscape HTTP Cookie File\n" +
		"#HttpOnly_127.0.0.1\tFALSE\t/\tFALSE\t1796719785\taip_session\tses-test-value\n" +
		"127.0.0.1\tFALSE\t/\tFALSE\t1796719785\tother\tplain\n"
	path := filepath.Join(t.TempDir(), "jar.txt")
	if err := os.WriteFile(path, []byte(jar), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := cookieFromJar(path); got != "ses-test-value" {
		t.Fatalf("cookieFromJar = %q, want ses-test-value", got)
	}
	if got := cookieFromJar(filepath.Join(t.TempDir(), "missing.txt")); got != "" {
		t.Fatalf("cookieFromJar(missing) = %q, want empty", got)
	}
}
