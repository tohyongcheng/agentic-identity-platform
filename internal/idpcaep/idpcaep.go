// Package idpcaep receives CAEP / RISC revocation signals from an
// identity provider (v1.2, spec §11).
//
// The platform already transmits CAEP signals to its own receivers
// (internal/signals, HS256 SETs between control planes). This package
// is the other direction: Entra, Okta and Google act as SSF
// transmitters and push signed Security Event Tokens (SET, RFC 8417)
// to POST /v1/signals/idp/{provider}. The SETs are RS256-signed by
// the IdP and verified against the IdP's JWKS — never against a
// shared secret, and never trusted on the basis of the HTTP caller.
//
// Event types accepted (per IdP, see docs/revocation.md):
//   - session-revoked (CAEP): the user's session is dead. When the
//     event carries an explicit session_id it revokes that session;
//     otherwise it revokes the user (all grants), which is the
//     fail-closed reading of a user-level session revocation.
//   - token-claims-change (CAEP): the user's claims changed — revoke
//     the user (all grants).
//   - credential-change (CAEP): the user's credential changed —
//     revoke the user.
//   - account-disabled, account-purged, account-credential-change-required
//     (Google RISC): revoke the user.
//
// A verified event is applied idempotently through the broker
// (RevokeFromSignal — no re-transmission, so signals cannot echo).
// An event for a subject the platform does not know is accepted
// (202) but not applied, and audited as such — retrying it would
// not help, so the transmitter is not asked to.
//
// Fail-closed rules: an unknown issuer, a missing/unknown kid, a
// bad signature, a wrong alg, an expired token, an iat more than 5
// minutes in the future, a wrong audience (when configured), or an
// event type outside the profile's allow-list is rejected. A
// provider with no profile configured refuses everything.
package idpcaep

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

// CAEP / RISC event type URIs.
const (
	EventSessionRevoked      = "https://schemas.openid.net/secevent/caep/event-type/session-revoked"
	EventTokenClaimsChange   = "https://schemas.openid.net/secevent/caep/event-type/token-claims-change"
	EventCredentialChange    = "https://schemas.openid.net/secevent/caep/event-type/credential-change"
	EventAccountDisabled     = "https://schemas.openid.net/secevent/risc/event-type/account-disabled"
	EventAccountPurged       = "https://schemas.openid.net/secevent/risc/event-type/account-purged"
	EventCredentialChangeReq = "https://schemas.openid.net/secevent/risc/event-type/account-credential-change-required"
)

// Profile is one IdP's CAEP/RISC receiver configuration.
type Profile struct {
	// Name is the URL segment: entra | okta | google.
	Name string
	// Issuer is the expected iss claim (exact match).
	Issuer string
	// JWKSURL is the IdP's JWKS endpoint.
	JWKSURL string
	// Audience, when non-empty, must appear in the aud claim.
	Audience string
	// AllowedEvents is the set of event-type URIs this profile accepts.
	AllowedEvents map[string]bool
}

// Event is a verified inbound IdP signal, normalised for the broker.
type Event struct {
	Type       string // CAEP/RISC event-type URI
	Issuer     string
	SubjectID  string // IdP subject (sub) — resolved to a local user by the caller
	Email      string // when the subject format is email
	SessionID  string // when the event names a specific session
	IssuedAt   time.Time
	ReceivedAt time.Time
}

// Kind returns the broker revoke kind for the event: "session" when
// a specific session is named, "user" otherwise. IdP subjects are
// users; only an explicit session_id narrows the blast radius.
func (e Event) Kind() string {
	if e.SessionID != "" {
		return "session"
	}
	return "user"
}

// Subject returns the local identifier to revoke: the session id
// for a session event, otherwise the IdP subject (resolved to a
// local user id by the caller).
func (e Event) Subject() string {
	if e.SessionID != "" {
		return e.SessionID
	}
	return e.SubjectID
}

// Verifier verifies IdP SETs against one profile's JWKS, with a
// cached key set (refetched on unknown kid or expiry).
type Verifier struct {
	Profile    Profile
	HTTPClient *http.Client

	mu      sync.Mutex
	keys    map[string]*rsa.PublicKey
	fetched time.Time
}

// NewVerifier returns a Verifier for a profile.
func NewVerifier(p Profile) *Verifier {
	return &Verifier{Profile: p, keys: map[string]*rsa.PublicKey{}}
}

func (v *Verifier) httpClient() *http.Client {
	if v.HTTPClient != nil {
		return v.HTTPClient
	}
	return &http.Client{Timeout: 15 * time.Second}
}

// VerifySET verifies an RS256 SET and returns the event it carries.
func (v *Verifier) VerifySET(raw string) (Event, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return Event{}, errors.New("idpcaep: malformed SET (want 3 parts)")
	}
	hdrJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return Event{}, errors.New("idpcaep: malformed SET header")
	}
	var hdr struct {
		Kid string `json:"kid"`
		Alg string `json:"alg"`
	}
	if err := json.Unmarshal(hdrJSON, &hdr); err != nil {
		return Event{}, errors.New("idpcaep: malformed SET header")
	}
	if hdr.Alg != "RS256" {
		return Event{}, fmt.Errorf("idpcaep: unsupported SET alg %q (want RS256)", hdr.Alg)
	}
	pub, err := v.key(hdr.Kid)
	if err != nil {
		return Event{}, err
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return Event{}, errors.New("idpcaep: malformed SET signature")
	}
	h := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, h[:], sig); err != nil {
		return Event{}, fmt.Errorf("idpcaep: SET signature invalid: %w", err)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Event{}, errors.New("idpcaep: malformed SET payload")
	}
	var claims struct {
		Iss    string                     `json:"iss"`
		Aud    any                        `json:"aud"`
		Iat    int64                      `json:"iat"`
		Exp    int64                      `json:"exp"`
		Jti    string                     `json:"jti"`
		Events map[string]json.RawMessage `json:"events"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return Event{}, errors.New("idpcaep: malformed SET claims")
	}
	if claims.Iss != v.Profile.Issuer {
		return Event{}, fmt.Errorf("idpcaep: SET issuer %q does not match profile %q", claims.Iss, v.Profile.Issuer)
	}
	if v.Profile.Audience != "" {
		ok := false
		switch a := claims.Aud.(type) {
		case string:
			ok = a == v.Profile.Audience
		case []any:
			for _, x := range a {
				if s, _ := x.(string); s == v.Profile.Audience {
					ok = true
				}
			}
		}
		if !ok {
			return Event{}, errors.New("idpcaep: SET audience does not match profile")
		}
	}
	now := time.Now().Unix()
	if claims.Exp > 0 && now > claims.Exp {
		return Event{}, errors.New("idpcaep: SET expired")
	}
	if claims.Iat > now+300 {
		return Event{}, errors.New("idpcaep: SET iat is more than 5 minutes in the future")
	}
	if len(claims.Events) != 1 {
		return Event{}, fmt.Errorf("idpcaep: SET must carry exactly one event, got %d", len(claims.Events))
	}
	for typ, rawBody := range claims.Events {
		if !v.Profile.AllowedEvents[typ] {
			return Event{}, fmt.Errorf("idpcaep: event type %q is not in this profile's allow-list", typ)
		}
		var body struct {
			Subject struct {
				Format string `json:"format"`
				Iss    string `json:"iss"`
				Sub    string `json:"sub"`
				Email  string `json:"email"`
			} `json:"subject"`
			SessionID string `json:"session_id"`
		}
		if err := json.Unmarshal(rawBody, &body); err != nil {
			return Event{}, errors.New("idpcaep: malformed SET event body")
		}
		ev := Event{Type: typ, Issuer: claims.Iss, SessionID: body.SessionID,
			IssuedAt: time.Unix(claims.Iat, 0).UTC()}
		switch body.Subject.Format {
		case "iss_sub", "opaque", "":
			ev.SubjectID = body.Subject.Sub
		case "email":
			ev.Email = body.Subject.Email
			ev.SubjectID = body.Subject.Email
		default:
			// Unknown subject format: keep the sub if present, so
			// the caller can still attempt resolution; a subject
			// that resolves to nobody is accepted-but-not-applied.
			ev.SubjectID = body.Subject.Sub
			ev.Email = body.Subject.Email
		}
		if ev.SubjectID == "" && ev.SessionID == "" {
			return Event{}, errors.New("idpcaep: SET event has no subject")
		}
		return ev, nil
	}
	return Event{}, errors.New("idpcaep: unreachable")
}

// key returns the RSA public key for kid, refetching the JWKS on a
// miss or when the cache is older than an hour.
func (v *Verifier) key(kid string) (*rsa.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if pub, ok := v.keys[kid]; ok && time.Since(v.fetched) < time.Hour {
		return pub, nil
	}
	if err := v.fetchLocked(); err != nil {
		return nil, err
	}
	pub, ok := v.keys[kid]
	if !ok {
		return nil, fmt.Errorf("idpcaep: no JWKS key for kid %q", kid)
	}
	return pub, nil
}

func (v *Verifier) fetchLocked() error {
	resp, err := v.httpClient().Get(v.Profile.JWKSURL)
	if err != nil {
		return fmt.Errorf("idpcaep: JWKS fetch failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("idpcaep: JWKS endpoint returned %d", resp.StatusCode)
	}
	var jwks struct {
		Keys []struct {
			Kid string `json:"kid"`
			Kty string `json:"kty"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&jwks); err != nil {
		return fmt.Errorf("idpcaep: invalid JWKS: %w", err)
	}
	keys := map[string]*rsa.PublicKey{}
	for _, k := range jwks.Keys {
		if k.Kty != "" && k.Kty != "RSA" {
			continue
		}
		nb, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			continue
		}
		eb, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil {
			continue
		}
		keys[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: int(new(big.Int).SetBytes(eb).Int64())}
	}
	v.keys = keys
	v.fetched = time.Now()
	return nil
}

// DefaultProfiles returns the built-in profiles for Entra, Okta and
// Google. Entra needs its tenant id; Okta its domain; Google is
// fixed. Audience is left empty (checked only when configured).
func DefaultProfiles(entraTenant, oktaDomain string) []Profile {
	out := []Profile{
		{
			Name: "google", Issuer: "https://accounts.google.com",
			JWKSURL: "https://www.googleapis.com/oauth2/v3/certs",
			AllowedEvents: map[string]bool{
				EventAccountDisabled: true, EventAccountPurged: true,
				EventCredentialChangeReq: true,
				EventSessionRevoked:      true, EventTokenClaimsChange: true,
				EventCredentialChange: true,
			},
		},
	}
	if entraTenant != "" {
		out = append(out, Profile{
			Name:    "entra",
			Issuer:  "https://login.microsoftonline.com/" + entraTenant + "/v2.0",
			JWKSURL: "https://login.microsoftonline.com/" + entraTenant + "/discovery/v2.0/keys",
			AllowedEvents: map[string]bool{
				EventSessionRevoked: true, EventTokenClaimsChange: true,
				EventCredentialChange: true,
			},
		})
	}
	if oktaDomain != "" {
		out = append(out, Profile{
			Name:    "okta",
			Issuer:  "https://" + oktaDomain + "/oauth2",
			JWKSURL: "https://" + oktaDomain + "/oauth2/v1/keys",
			AllowedEvents: map[string]bool{
				EventSessionRevoked: true, EventTokenClaimsChange: true,
				EventCredentialChange: true,
			},
		})
	}
	return out
}
