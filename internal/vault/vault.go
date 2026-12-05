// Package vault implements envelope encryption for stored credentials.
// v0.4e: per-team data keys (DEKs) wrapped by the per-tenant master
// (KEK) key with AES-256-GCM. A team's DEK is cryptographically
// separate from every other team's: a ciphertext sealed under team
// A's DEK cannot be opened with team B's DEK, even by a caller in
// the same tenant. DEK versions are retained on rotation so old
// ciphertexts stay decryptable until their leases expire; the master
// key can be rotated without a restart (every DEK is re-wrapped);
// ShredTeamKeys / ShredTenantKeys delete a team's / tenant's DEKs,
// crypto-shredding everything sealed under them.
//
// DEKs live in memory only (as in v0.1): a process restart already
// invalidated stored ciphertexts, and rotation does not change that.
// Production deployments should point the KMS interface at AWS KMS /
// GCP KMS / Azure Key Vault / HSM (see docs). Plaintext refresh
// tokens exist only in broker memory, only to mint.
//
// Ciphertext format (v0.4e): "aipv2:" + base64(version || nonce ||
// ciphertext). The version byte selects the DEK version that sealed
// it. Ciphertexts in the pre-v0.4e format (bare base64, no prefix)
// are rejected: they were sealed under a per-tenant key that no
// longer exists, and were in-process-only anyway.
package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
)

// dekVersion is one generation of a team's DEK. The raw key is kept
// only in memory; wrapped is the same key sealed under the current
// master key, so a master rotation can re-wrap without ever exposing
// the key outside the vault.
type dekVersion struct {
	Version int
	Wrapped []byte // DEK sealed with AES-256-GCM under the master key
	Retired bool   // retired versions still decrypt, but never seal new values
}

type Vault struct {
	mu     sync.Mutex
	master []byte
	keyID  string
	// deks maps tenantID + "\x00" + teamID -> ordered DEK versions
	// (oldest first). teamID "" is the tenant-level key, used for
	// secrets with no team scope (local secret provider, demo seed).
	deks map[string][]*dekVersion
}

// New creates a vault. masterKeyHex must be 64 hex chars (32 bytes).
// If empty, an ephemeral key is generated (dev only) and a warning is returned.
func New(masterKeyHex string) (*Vault, error) {
	if masterKeyHex == "" {
		k := make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, k); err != nil {
			return nil, err
		}
		return &Vault{master: k, deks: map[string][]*dekVersion{}, keyID: "local-dev-ephemeral"}, fmt.Errorf("WARNING: no AIP_MASTER_KEY set, using an ephemeral dev key — stored credentials will not survive restart")
	}
	b, err := hex.DecodeString(masterKeyHex)
	if err != nil || len(b) != 32 {
		return nil, errors.New("AIP_MASTER_KEY must be 64 hex chars (32 bytes)")
	}
	return &Vault{master: b, deks: map[string][]*dekVersion{}, keyID: "local-kms-v1"}, nil
}

func (v *Vault) KeyID() string { return v.keyID }

// DEKKeyID identifies the current DEK version for a tenant/team, for
// storage alongside a ciphertext (e.g. Connection.KeyID).
func (v *Vault) DEKKeyID(tenantID, teamID string) string {
	v.mu.Lock()
	defer v.mu.Unlock()
	vers := v.deks[dekScope(tenantID, teamID)]
	ver := 1
	if len(vers) > 0 {
		ver = vers[len(vers)-1].Version
	}
	return fmt.Sprintf("%s:team/%s/v%d", v.keyID, teamID, ver)
}

func dekScope(tenantID, teamID string) string { return tenantID + "\x00" + teamID }

// wrap seals a fresh DEK under the master key. Caller must hold v.mu.
func (v *Vault) wrapDEK(dek []byte) ([]byte, error) {
	return seal(v.master, dek)
}

// unwrap opens a wrapped DEK with the master key. Caller must hold v.mu.
func (v *Vault) unwrapDEK(wrapped []byte) ([]byte, error) {
	return open(v.master, wrapped)
}

// currentDEK returns the active (non-retired) DEK version for a
// scope, creating version 1 on first use. Caller must hold v.mu.
func (v *Vault) currentDEK(scope string) (*dekVersion, error) {
	vers := v.deks[scope]
	for i := len(vers) - 1; i >= 0; i-- {
		if !vers[i].Retired {
			return vers[i], nil
		}
	}
	raw := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return nil, err
	}
	wrapped, err := v.wrapDEK(raw)
	if err != nil {
		return nil, err
	}
	dv := &dekVersion{Version: len(vers) + 1, Wrapped: wrapped}
	v.deks[scope] = append(vers, dv)
	return dv, nil
}

// dekKey unwraps the DEK for a scope+version. Caller must hold v.mu.
func (v *Vault) dekKey(scope string, version int) ([]byte, error) {
	for _, dv := range v.deks[scope] {
		if dv.Version == version {
			return v.unwrapDEK(dv.Wrapped)
		}
	}
	return nil, fmt.Errorf("no DEK version %d for scope", version)
}

func seal(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return g.Seal(nonce, nonce, plaintext, nil), nil
}

func open(key, raw []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(raw) < g.NonceSize() {
		return nil, errors.New("ciphertext too short")
	}
	return g.Open(nil, raw[:g.NonceSize()], raw[g.NonceSize():], nil)
}

// sealValue seals plaintext under a DEK version, in the v0.4e format.
func sealValue(dek []byte, version int, plaintext []byte) (string, error) {
	raw, err := seal(dek, plaintext)
	if err != nil {
		return "", err
	}
	out := append([]byte{byte(version)}, raw...)
	return "aipv2:" + base64.StdEncoding.EncodeToString(out), nil
}

// EncryptRefreshFor encrypts a provider refresh token for a tenant/team.
func (v *Vault) EncryptRefreshFor(tenantID, teamID, plaintext string) (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	dv, err := v.currentDEK(dekScope(tenantID, teamID))
	if err != nil {
		return "", err
	}
	key, err := v.unwrapDEK(dv.Wrapped)
	if err != nil {
		return "", err
	}
	return sealValue(key, dv.Version, []byte(plaintext))
}

// EncryptRefresh encrypts for a tenant with no team scope (tenant-level key).
func (v *Vault) EncryptRefresh(tenantID, plaintext string) (string, error) {
	return v.EncryptRefreshFor(tenantID, "", plaintext)
}

// DecryptRefreshFor decrypts a stored refresh token. It tries each
// team in teamIDs in order (typically the agent's team, then the
// grant user's team) and nothing else: a ciphertext sealed under any
// other team's DEK — or under the tenant-level key — fails. Team
// isolation is cryptographic, not a team_id check. Callers that
// legitimately hold tenant-level ciphertexts use DecryptRefresh.
func (v *Vault) DecryptRefreshFor(tenantID string, teamIDs []string, encoded string) (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if !strings.HasPrefix(encoded, "aipv2:") {
		return "", errors.New("unsupported ciphertext version (pre-v0.4e format)")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(encoded, "aipv2:"))
	if err != nil || len(raw) < 2 {
		return "", errors.New("malformed ciphertext")
	}
	var lastErr error
	for _, teamID := range teamIDs {
		scope := dekScope(tenantID, teamID)
		key, err := v.dekKey(scope, int(raw[0]))
		if err != nil {
			lastErr = err
			continue
		}
		plain, err := open(key, raw[1:])
		if err == nil {
			return string(plain), nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("no DEK available for scope")
	}
	return "", lastErr
}

// DecryptRefresh decrypts a tenant-level (no team scope) ciphertext.
// Callers must not log or return it.
func (v *Vault) DecryptRefresh(tenantID, encoded string) (string, error) {
	return v.DecryptRefreshFor(tenantID, []string{""}, encoded)
}

// RotateTeamDEK retires the current DEK version for a tenant/team and
// creates a fresh one. Old versions stay decryptable until their
// ciphertexts' leases expire (or the team is shredded); new values
// are sealed under the new version. No restart is needed.
func (v *Vault) RotateTeamDEK(tenantID, teamID string) (int, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	scope := dekScope(tenantID, teamID)
	vers := v.deks[scope]
	for _, dv := range vers {
		dv.Retired = true
	}
	raw := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return 0, err
	}
	wrapped, err := v.wrapDEK(raw)
	if err != nil {
		return 0, err
	}
	dv := &dekVersion{Version: len(vers) + 1, Wrapped: wrapped}
	v.deks[scope] = append(vers, dv)
	return dv.Version, nil
}

// RotateMasterKey swaps the master (KEK) key and re-wraps every DEK
// version under the new key, without a restart. Old ciphertexts keep
// decrypting: their DEKs are unchanged, only the wrapping changed.
// newMasterHex must be 64 hex chars (32 bytes).
func (v *Vault) RotateMasterKey(newMasterHex string) error {
	b, err := hex.DecodeString(newMasterHex)
	if err != nil || len(b) != 32 {
		return errors.New("new master key must be 64 hex chars (32 bytes)")
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	// Unwrap every DEK with the old master first, so a failure
	// leaves the vault untouched.
	plain := map[string]map[int][]byte{}
	for scope, vers := range v.deks {
		plain[scope] = map[int][]byte{}
		for _, dv := range vers {
			k, err := v.unwrapDEK(dv.Wrapped)
			if err != nil {
				return fmt.Errorf("cannot re-wrap DEK: %w", err)
			}
			plain[scope][dv.Version] = k
		}
	}
	oldMaster := v.master
	v.master = b
	// Re-wrap under the new master; roll back on any failure.
	for scope, vers := range v.deks {
		for _, dv := range vers {
			wrapped, err := seal(v.master, plain[scope][dv.Version])
			if err != nil {
				v.master = oldMaster
				return fmt.Errorf("cannot re-wrap DEK: %w", err)
			}
			dv.Wrapped = wrapped
		}
	}
	v.keyID = "local-kms-v2"
	return nil
}

// ShredTeamKeys deletes every DEK version for a tenant/team.
// Ciphertexts sealed under them become permanently undecryptable:
// this is the crypto-shredding step of team off-boarding. It does
// not delete the stored ciphertexts themselves — they are inert.
func (v *Vault) ShredTeamKeys(tenantID, teamID string) int {
	v.mu.Lock()
	defer v.mu.Unlock()
	scope := dekScope(tenantID, teamID)
	n := len(v.deks[scope])
	delete(v.deks, scope)
	return n
}

// ShredTenantKeys deletes every DEK for a tenant (all teams plus the
// tenant-level key). Returns the number of DEK versions destroyed.
func (v *Vault) ShredTenantKeys(tenantID string) int {
	v.mu.Lock()
	defer v.mu.Unlock()
	n := 0
	for scope := range v.deks {
		if strings.HasPrefix(scope, tenantID+"\x00") {
			n += len(v.deks[scope])
			delete(v.deks, scope)
		}
	}
	return n
}

// DEKVersions reports the live and retired DEK versions for a
// tenant/team (for admin introspection; never returns key material).
func (v *Vault) DEKVersions(tenantID, teamID string) []int {
	v.mu.Lock()
	defer v.mu.Unlock()
	var out []int
	for _, dv := range v.deks[dekScope(tenantID, teamID)] {
		out = append(out, dv.Version)
	}
	return out
}
