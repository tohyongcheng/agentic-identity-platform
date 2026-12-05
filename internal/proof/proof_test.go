package proof

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func TestIssueVerifyRoundTrip(t *testing.T) {
	d, err := NewDPoP()
	if err != nil {
		t.Fatal(err)
	}
	tok, err := d.Issue(Claims{Method: "GET", URL: "https://api.github.com/repos", AccessTokenHash: AccessTokenHash("tok123")})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Verify(tok, Claims{Method: "GET", URL: "https://api.github.com/repos", AccessTokenHash: AccessTokenHash("tok123")}); err != nil {
		t.Fatalf("valid proof rejected: %v", err)
	}
}

func TestWrongMethodRejected(t *testing.T) {
	d, _ := NewDPoP()
	tok, _ := d.Issue(Claims{Method: "GET", URL: "https://api.github.com/repos"})
	if err := d.Verify(tok, Claims{Method: "POST", URL: "https://api.github.com/repos"}); err == nil {
		t.Fatal("proof for GET must not verify for POST")
	}
}

func TestWrongURLRejected(t *testing.T) {
	d, _ := NewDPoP()
	tok, _ := d.Issue(Claims{Method: "GET", URL: "https://api.github.com/repos"})
	if err := d.Verify(tok, Claims{Method: "GET", URL: "https://api.github.com/other"}); err == nil {
		t.Fatal("proof for one URL must not verify for another")
	}
}

func TestWrongAccessTokenRejected(t *testing.T) {
	d, _ := NewDPoP()
	tok, _ := d.Issue(Claims{Method: "GET", URL: "https://api.github.com/repos", AccessTokenHash: AccessTokenHash("tokA")})
	// A stolen token (tokB) cannot reuse a proof bound to tokA.
	if err := d.Verify(tok, Claims{Method: "GET", URL: "https://api.github.com/repos", AccessTokenHash: AccessTokenHash("tokB")}); err == nil {
		t.Fatal("proof bound to tokA must not verify for tokB")
	}
}

func TestReplayRejected(t *testing.T) {
	d, _ := NewDPoP()
	tok, _ := d.Issue(Claims{Method: "GET", URL: "https://api.github.com/repos"})
	want := Claims{Method: "GET", URL: "https://api.github.com/repos"}
	if err := d.Verify(tok, want); err != nil {
		t.Fatalf("first use rejected: %v", err)
	}
	if err := d.Verify(tok, want); err == nil {
		t.Fatal("second use of the same proof must be rejected as a replay")
	}
}

func TestExpiredProofRejected(t *testing.T) {
	d, _ := NewDPoP()
	now := time.Now()
	d.now = func() time.Time { return now }
	tok, _ := d.Issue(Claims{Method: "GET", URL: "https://api.github.com/repos", IssuedAt: now})
	d.now = func() time.Time { return now.Add(2 * time.Minute) }
	if err := d.Verify(tok, Claims{Method: "GET", URL: "https://api.github.com/repos"}); err == nil {
		t.Fatal("proof older than MaxProofAge must be rejected")
	}
}

func TestTamperedPayloadRejected(t *testing.T) {
	d, _ := NewDPoP()
	tok, _ := d.Issue(Claims{Method: "GET", URL: "https://api.github.com/repos"})
	parts := strings.Split(tok, ".")
	// Flip a character in the payload segment.
	pay := []byte(parts[1])
	pay[0] = 'A'
	tampered := parts[0] + "." + string(pay) + "." + parts[2]
	if err := d.Verify(tampered, Claims{Method: "GET", URL: "https://api.github.com/repos"}); err == nil {
		t.Fatal("tampered proof must be rejected")
	}
}

func TestOtherKeyRejected(t *testing.T) {
	d1, _ := NewDPoP()
	d2, _ := NewDPoP()
	tok, _ := d1.Issue(Claims{Method: "GET", URL: "https://api.github.com/repos"})
	if err := d2.Verify(tok, Claims{Method: "GET", URL: "https://api.github.com/repos"}); err == nil {
		t.Fatal("proof signed by another key must be rejected")
	}
}

func TestSeedRoundTrip(t *testing.T) {
	d1, _ := NewDPoP()
	seed := d1.priv.Seed()
	d2, err := NewDPoPFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	tok, _ := d1.Issue(Claims{Method: "GET", URL: "https://example.com/x"})
	if err := d2.Verify(tok, Claims{Method: "GET", URL: "https://example.com/x"}); err != nil {
		t.Fatalf("seed-rebuilt verifier must accept the issuer's proof: %v", err)
	}
	if _, err := NewDPoPFromSeed([]byte("too short")); err == nil {
		t.Fatal("short seed must be rejected")
	}
}

func TestAccessTokenHash(t *testing.T) {
	if h := AccessTokenHash("abc"); h == AccessTokenHash("abd") {
		t.Fatal("hash must differ per token")
	}
	if _, err := base64.RawURLEncoding.DecodeString(AccessTokenHash("abc")); err != nil {
		t.Fatalf("ath must be base64url: %v", err)
	}
}

func TestVerifyWithCallerKey(t *testing.T) {
	// A proof issued by a fresh DPoP and verified with its own
	// public key via VerifyWithKey must pass.
	d, _ := NewDPoP()
	tok, _ := d.Issue(Claims{Method: "POST", URL: "https://api.github.com/x"})
	if err := VerifyWithKey(tok, Claims{Method: "POST", URL: "https://api.github.com/x"}, d.pub, time.Now()); err != nil {
		t.Fatalf("VerifyWithKey rejected a valid proof: %v", err)
	}
}
