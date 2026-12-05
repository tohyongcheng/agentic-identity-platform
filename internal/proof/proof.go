// Package proof implements sender-constrained proof tokens
// (spec §5, §10). A bearer token alone replays if stolen; a proof
// token binds the token to the workload that holds the key, the
// HTTP method, the URL and the access token itself, so a stolen
// token is useless without the key.
//
// ProofToken is the interface. The DPoP implementation (RFC 9449,
// Ed25519) ships now; a WIMSE proof token plugs into the same
// interface later — the broker and gateway only ever see the
// interface, never a token format.
package proof

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// Claims is what a proof token proves. Method and URL bind the
// proof to one HTTP request; AccessTokenHash (ath) binds it to
// the access token it accompanies; without ath the proof binds
// only the workload key (used for the exchange call itself).
type Claims struct {
	Method          string // htm, e.g. "POST"
	URL             string // htu, e.g. "https://api.github.com/repos"
	Audience        string // downstream service, for logging/audit only
	AccessTokenHash string // ath: base64url(SHA-256(access token)), "" when not bound to a token
	IssuedAt        time.Time
	JTI             string // unique per proof; replayed JTIs are rejected
}

// ProofToken issues and verifies proof tokens.
type ProofToken interface {
	// Issue mints a proof token for claims. JTI/IssuedAt are
	// filled in when empty.
	Issue(c Claims) (string, error)
	// Verify checks signature, method, URL, access-token binding,
	// freshness and replay, in that order. It never returns the
	// token or the key.
	Verify(token string, expected Claims) error
	// Type returns the token type, e.g. "DPoP".
	Type() string
	// PublicKey returns the public key a verifier needs, in JWK
	// form (kty OKP, crv Ed25519, x base64url). The private key
	// never leaves the issuer.
	PublicKey() (map[string]string, error)
}

// AccessTokenHash returns the ath value for an access token:
// base64url(SHA-256(token)), per RFC 9449 §4.2.
func AccessTokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// MaxProofAge is how old a proof may be: DPoP proofs are
// single-request, so 60s is generous. Older proofs are rejected
// even with a valid signature.
const MaxProofAge = 60 * time.Second

// MaxClockSkew tolerates clock differences between issuer and
// verifier when checking iat.
const MaxClockSkew = 5 * time.Second

var (
	ErrBadProof      = errors.New("proof: invalid proof token")
	ErrProofReplay   = errors.New("proof: proof token replayed (jti already seen)")
	ErrProofExpired  = errors.New("proof: proof token too old")
	ErrProofMismatch = errors.New("proof: method, url or access-token binding mismatch")
)

// --- DPoP (RFC 9449), Ed25519 ---

// DPoP is a ProofToken backed by an Ed25519 key. The issuer holds
// the private key; the verifier holds only the public key. In this
// codebase one process can hold both halves (broker issues,
// gateway verifies) — in a split deployment the gateway gets the
// public key only, via PublicKey().
type DPoP struct {
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey

	mu   sync.Mutex
	seen map[string]time.Time // jti -> expiry; replay store
	now  func() time.Time
	rand func([]byte) (int, error)
}

// NewDPoP generates a fresh ephemeral keypair. Use it when no key
// is configured: proofs verify within this process only, and a
// restart invalidates outstanding proofs (they live ≤60s anyway).
func NewDPoP() (*DPoP, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &DPoP{priv: priv, pub: pub, seen: map[string]time.Time{}}, nil
}

// NewDPoPFromSeed rebuilds a keypair from a 32-byte Ed25519 seed
// (e.g. from AIP_DPOP_KEY, base64). A stable key survives restarts,
// so proofs stay valid across deploys of one replica.
func NewDPoPFromSeed(seed []byte) (*DPoP, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("proof: seed must be %d bytes, got %d", ed25519.SeedSize, len(seed))
	}
	priv := ed25519.NewKeyFromSeed(seed)
	return &DPoP{priv: priv, pub: priv.Public().(ed25519.PublicKey), seen: map[string]time.Time{}}, nil
}

func (d *DPoP) Type() string { return "DPoP" }

func (d *DPoP) clock() time.Time {
	if d.now != nil {
		return d.now()
	}
	return time.Now()
}

func (d *DPoP) PublicKey() (map[string]string, error) {
	return map[string]string{
		"kty": "OKP",
		"crv": "Ed25519",
		"x":   base64.RawURLEncoding.EncodeToString(d.pub),
	}, nil
}

type dpopHeader struct {
	Typ string            `json:"typ"`
	Alg string            `json:"alg"`
	JWK map[string]string `json:"jwk"`
}

type dpopPayload struct {
	HTM string `json:"htm"`
	HTU string `json:"htu"`
	IAT int64  `json:"iat"`
	JTI string `json:"jti"`
	ATH string `json:"ath,omitempty"`
}

func (d *DPoP) Issue(c Claims) (string, error) {
	now := d.clock()
	if c.JTI == "" {
		b := make([]byte, 16)
		r := d.rand
		if r == nil {
			r = rand.Read
		}
		if _, err := r(b); err != nil {
			return "", err
		}
		c.JTI = base64.RawURLEncoding.EncodeToString(b)
	}
	if c.IssuedAt.IsZero() {
		c.IssuedAt = now
	}
	jwk, err := d.PublicKey()
	if err != nil {
		return "", err
	}
	hdr, err := json.Marshal(dpopHeader{Typ: "dpop+jwt", Alg: "EdDSA", JWK: jwk})
	if err != nil {
		return "", err
	}
	pay, err := json.Marshal(dpopPayload{
		HTM: c.Method, HTU: c.URL, IAT: c.IssuedAt.Unix(), JTI: c.JTI, ATH: c.AccessTokenHash,
	})
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(pay)
	sig := ed25519.Sign(d.priv, []byte(enc))
	return enc + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func (d *DPoP) Verify(token string, expected Claims) error {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return fmt.Errorf("%w: malformed token", ErrBadProof)
	}
	var hdr dpopHeader
	hb, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || json.Unmarshal(hb, &hdr) != nil {
		return fmt.Errorf("%w: bad header", ErrBadProof)
	}
	if hdr.Typ != "dpop+jwt" || hdr.Alg != "EdDSA" {
		return fmt.Errorf("%w: typ must be dpop+jwt, alg EdDSA", ErrBadProof)
	}
	// The key in the header must be this verifier's key: a proof
	// signed by any other key is not a proof from our gateway.
	if hdr.JWK["x"] != base64.RawURLEncoding.EncodeToString(d.pub) ||
		hdr.JWK["kty"] != "OKP" || hdr.JWK["crv"] != "Ed25519" {
		return fmt.Errorf("%w: unknown key", ErrBadProof)
	}
	pb, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return fmt.Errorf("%w: bad payload", ErrBadProof)
	}
	var pay dpopPayload
	if err := json.Unmarshal(pb, &pay); err != nil {
		return fmt.Errorf("%w: bad payload", ErrBadProof)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return fmt.Errorf("%w: bad signature", ErrBadProof)
	}
	if !ed25519.Verify(d.pub, []byte(parts[0]+"."+parts[1]), sig) {
		return fmt.Errorf("%w: bad signature", ErrBadProof)
	}
	// Binding: method, URL and access-token hash must match the
	// request being made — a proof for another call does not work.
	if pay.HTM != expected.Method || pay.HTU != expected.URL {
		return fmt.Errorf("%w: htm/htu %q %q != expected %q %q",
			ErrProofMismatch, pay.HTM, pay.HTU, expected.Method, expected.URL)
	}
	if expected.AccessTokenHash != "" && pay.ATH != expected.AccessTokenHash {
		return fmt.Errorf("%w: ath does not match the access token", ErrProofMismatch)
	}
	// Freshness.
	iat := time.Unix(pay.IAT, 0)
	now := d.clock()
	if iat.After(now.Add(MaxClockSkew)) {
		return fmt.Errorf("%w: iat in the future", ErrBadProof)
	}
	if now.Sub(iat) > MaxProofAge+MaxClockSkew {
		return fmt.Errorf("%w: issued %v ago", ErrProofExpired, now.Sub(iat))
	}
	// Replay: a JTI may be used exactly once within its lifetime.
	d.mu.Lock()
	defer d.mu.Unlock()
	if exp, ok := d.seen[pay.JTI]; ok && now.Before(exp) {
		return ErrProofReplay
	}
	// Prune expired JTIs so the store stays bounded.
	for j, exp := range d.seen {
		if now.After(exp) {
			delete(d.seen, j)
		}
	}
	d.seen[pay.JTI] = iat.Add(MaxProofAge + MaxClockSkew)
	return nil
}

// VerifyWithKey verifies a proof against an explicit public key
// (the caller's JWK, for the exception-mint path where a CLI/SDK
// holds its own key). It is the same check as Verify, but the key
// comes from the caller instead of this verifier's keypair.
func VerifyWithKey(token string, expected Claims, pubKey ed25519.PublicKey, now time.Time) error {
	v := &DPoP{pub: pubKey, seen: map[string]time.Time{}, now: func() time.Time { return now }}
	// Verify uses d.pub for the header-key check; the caller key
	// is the expected key, so this is correct here.
	return v.Verify(token, expected)
}

var _ ProofToken = (*DPoP)(nil)
