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
// DEKs live in memory only (as in v0.1) unless a DEKStore is
// attached (v1.4): with a store, every DEK version is persisted
// wrapped under the master key, so any replica sharing the store
// can decrypt a ciphertext sealed by another replica. Without a
// store — local/laptop mode — a process restart already invalidated
// stored ciphertexts, and rotation does not change that.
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
	// store, when non-nil, persists every DEK version (wrapped
	// under the master key) so other replicas sharing the store
	// can load it. The in-memory map is a cache over the store:
	// a miss reloads the scope from the store before giving up.
	store DEKStore
}

// New creates a vault. masterKeyHex must be 64 hex chars (32 bytes).
// If empty, an ephemeral key is generated (dev only) and a warning is returned.
func New(masterKeyHex string) (*Vault, error) {
	return NewWithStore(masterKeyHex, nil)
}

// NewWithStore is New with a shared DEK store attached (v1.4). The
// store holds only wrapped DEKs; the master key never leaves the
// process. A nil store means the v0.4e in-memory behaviour.
func NewWithStore(masterKeyHex string, store DEKStore) (*Vault, error) {
	if masterKeyHex == "" {
		k := make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, k); err != nil {
			return nil, err
		}
		return &Vault{master: k, deks: map[string][]*dekVersion{}, keyID: "local-dev-ephemeral", store: store}, fmt.Errorf("WARNING: no AIP_MASTER_KEY set, using an ephemeral dev key — stored credentials will not survive restart")
	}
	b, err := hex.DecodeString(masterKeyHex)
	if err != nil || len(b) != 32 {
		return nil, errors.New("AIP_MASTER_KEY must be 64 hex chars (32 bytes)")
	}
	return &Vault{master: b, deks: map[string][]*dekVersion{}, keyID: "local-kms-v1", store: store}, nil
}

// HasSharedDEKs reports whether this vault persists DEKs to a
// shared store (Postgres when DATABASE_URL is set) or keeps them
// in memory only (local mode).
func (v *Vault) HasSharedDEKs() bool { return v.store != nil }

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

// loadScopeLocked replaces the cached DEK versions for a scope
// with what the shared store holds (v1.4). No-op without a store.
// Caller must hold v.mu. A store error is returned so callers can
// fail closed instead of minting under a stale or missing key.
func (v *Vault) loadScopeLocked(scope string) error {
	if v.store == nil {
		return nil
	}
	tenantID, teamID := splitScope(scope)
	stored, err := v.store.LoadDEKs(tenantID, teamID)
	if err != nil {
		return fmt.Errorf("load DEKs for scope: %w", err)
	}
	vers := make([]*dekVersion, 0, len(stored))
	for _, d := range sortDEKs(stored) {
		vers = append(vers, &dekVersion{Version: d.Version, Wrapped: d.Wrapped, Retired: d.Retired})
	}
	v.deks[scope] = vers
	return nil
}

func splitScope(scope string) (string, string) {
	for i := 0; i < len(scope); i++ {
		if scope[i] == 0 {
			return scope[:i], scope[i+1:]
		}
	}
	return scope, ""
}

// persistDEKLocked writes one DEK version to the shared store
// (insert-if-absent; a racing replica's earlier insert wins and
// this one is a no-op). No-op without a store. Caller must hold v.mu.
func (v *Vault) persistDEKLocked(tenantID, teamID string, dv *dekVersion) error {
	if v.store == nil {
		return nil
	}
	return v.store.InsertDEK(StoredDEK{TenantID: tenantID, TeamID: teamID, Version: dv.Version, Wrapped: dv.Wrapped, Retired: dv.Retired})
}

// currentDEK returns the active (non-retired) DEK version for a
// scope, creating version 1 on first use. Caller must hold v.mu.
//
// With a shared store (v1.4) the scope is reloaded first, so a
// replica that never saw this scope picks up the DEK another
// replica created instead of minting a divergent one. If two
// replicas race to create version 1, the store's insert-if-absent
// keeps the first writer's DEK; the loser reloads and uses it.
func (v *Vault) currentDEK(scope string) (*dekVersion, error) {
	if v.store != nil {
		if err := v.loadScopeLocked(scope); err != nil {
			return nil, err
		}
	}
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
	if v.store != nil {
		tenantID, teamID := splitScope(scope)
		if err := v.persistDEKLocked(tenantID, teamID, dv); err != nil {
			return nil, fmt.Errorf("persist DEK: %w", err)
		}
		// Reload: a racing replica may have won the insert, in
		// which case the stored version 1 is theirs, not ours.
		if err := v.loadScopeLocked(scope); err != nil {
			return nil, err
		}
		for i := len(v.deks[scope]) - 1; i >= 0; i-- {
			if !v.deks[scope][i].Retired {
				return v.deks[scope][i], nil
			}
		}
		return nil, errors.New("no active DEK version after persist")
	}
	v.deks[scope] = append(vers, dv)
	return dv, nil
}

// dekKey unwraps the DEK for a scope+version. Caller must hold v.mu.
//
// With a shared store (v1.4) the scope is reloaded from the store
// on every call, so the store is the source of truth: a DEK
// shredded or re-wrapped by another replica is gone (or changed)
// here too, even if this replica's cache still holds the old
// wrapped value. A warm cache must never outlive a shred. A store
// failure fails the decrypt closed.
func (v *Vault) dekKey(scope string, version int) ([]byte, error) {
	if v.store != nil {
		if err := v.loadScopeLocked(scope); err != nil {
			return nil, err
		}
	}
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
//
// With a shared store (v1.4) the retirements and the new version
// are persisted, so every replica sees the rotation; a store
// failure fails the rotation (the in-memory flags are rolled back)
// rather than leaving replicas disagreeing about the active DEK.
func (v *Vault) RotateTeamDEK(tenantID, teamID string) (int, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	scope := dekScope(tenantID, teamID)
	if v.store != nil {
		if err := v.loadScopeLocked(scope); err != nil {
			return 0, err
		}
	}
	vers := v.deks[scope]
	// Retire in memory first, then persist; roll back on failure.
	wasRetired := make([]bool, len(vers))
	for i, dv := range vers {
		wasRetired[i] = dv.Retired
		dv.Retired = true
	}
	persistRetire := func() error {
		if v.store == nil {
			return nil
		}
		for _, dv := range vers {
			if err := v.store.UpdateDEK(StoredDEK{TenantID: tenantID, TeamID: teamID, Version: dv.Version, Wrapped: dv.Wrapped, Retired: true}); err != nil {
				return err
			}
		}
		return nil
	}
	if err := persistRetire(); err != nil {
		for i, dv := range vers {
			dv.Retired = wasRetired[i]
		}
		return 0, fmt.Errorf("persist DEK retirement: %w", err)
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
	if v.store != nil {
		if err := v.persistDEKLocked(tenantID, teamID, dv); err != nil {
			// The retirement already persisted; the new version
			// was never inserted, so the next use retries the
			// same version number (insert-if-absent) and succeeds.
			_ = v.loadScopeLocked(scope)
			return 0, fmt.Errorf("persist rotated DEK: %w", err)
		}
		if err := v.loadScopeLocked(scope); err != nil {
			return 0, err
		}
		for i := len(v.deks[scope]) - 1; i >= 0; i-- {
			if !v.deks[scope][i].Retired {
				return v.deks[scope][i].Version, nil
			}
		}
		return 0, errors.New("no active DEK version after rotation")
	}
	v.deks[scope] = append(vers, dv)
	return dv.Version, nil
}

// RotateMasterKey swaps the master (KEK) key and re-wraps every DEK
// version under the new key, without a restart. Old ciphertexts keep
// decrypting: their DEKs are unchanged, only the wrapping changed.
// newMasterHex must be 64 hex chars (32 bytes).
//
// With a shared store (v1.4) every persisted DEK is re-wrapped too:
// the store is reloaded first (so DEKs created by other replicas
// are included), all new wrapped values are computed in memory,
// and only then are they persisted. A persist failure rolls the
// persisted rows back to their old wrapped values best-effort and
// leaves the in-memory master unchanged, so no replica is left
// holding DEKs wrapped under a key it does not have.
func (v *Vault) RotateMasterKey(newMasterHex string) error {
	b, err := hex.DecodeString(newMasterHex)
	if err != nil || len(b) != 32 {
		return errors.New("new master key must be 64 hex chars (32 bytes)")
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.store != nil {
		if err := v.loadAllLocked(); err != nil {
			return err
		}
	}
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
	// Compute every new wrapped value before touching the store.
	rewrapped := map[string]map[int][]byte{}
	for scope, vers := range v.deks {
		rewrapped[scope] = map[int][]byte{}
		for _, dv := range vers {
			wrapped, err := seal(b, plain[scope][dv.Version])
			if err != nil {
				return fmt.Errorf("cannot re-wrap DEK: %w", err)
			}
			rewrapped[scope][dv.Version] = wrapped
		}
	}
	if v.store != nil {
		// Persist all re-wrapped DEKs; on failure, roll the
		// already-written rows back to their old wrapped values.
		var written []StoredDEK
		for scope, vers := range v.deks {
			tenantID, teamID := splitScope(scope)
			for _, dv := range vers {
				d := StoredDEK{TenantID: tenantID, TeamID: teamID, Version: dv.Version, Wrapped: rewrapped[scope][dv.Version], Retired: dv.Retired}
				if err := v.store.UpdateDEK(d); err != nil {
					for _, w := range written {
						_ = v.store.UpdateDEK(w)
					}
					return fmt.Errorf("persist re-wrapped DEK: %w", err)
				}
				written = append(written, StoredDEK{TenantID: tenantID, TeamID: teamID, Version: dv.Version, Wrapped: dv.Wrapped, Retired: dv.Retired})
			}
		}
	}
	v.master = b
	for scope, vers := range v.deks {
		for _, dv := range vers {
			dv.Wrapped = rewrapped[scope][dv.Version]
		}
	}
	v.keyID = "local-kms-v2"
	return nil
}

// loadAllLocked replaces the whole in-memory DEK cache with what
// the shared store holds (v1.4, for master rotation). No-op without
// a store. Caller must hold v.mu.
func (v *Vault) loadAllLocked() error {
	if v.store == nil {
		return nil
	}
	stored, err := v.store.LoadAllDEKs()
	if err != nil {
		return fmt.Errorf("load all DEKs: %w", err)
	}
	fresh := map[string][]*dekVersion{}
	for _, d := range sortDEKs(stored) {
		scope := dekScope(d.TenantID, d.TeamID)
		fresh[scope] = append(fresh[scope], &dekVersion{Version: d.Version, Wrapped: d.Wrapped, Retired: d.Retired})
	}
	v.deks = fresh
	return nil
}

// ShredTeamKeys deletes every DEK version for a tenant/team.
// Ciphertexts sealed under them become permanently undecryptable:
// this is the crypto-shredding step of team off-boarding. It does
// not delete the stored ciphertexts themselves — they are inert.
//
// With a shared store (v1.4) the DEKs are deleted from the store
// first; a store failure fails closed (the in-memory DEKs are kept
// and 0 is returned) so one replica cannot believe the team is
// shredded while another can still decrypt.
func (v *Vault) ShredTeamKeys(tenantID, teamID string) int {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.store != nil {
		n, err := v.store.DeleteDEKs(tenantID, teamID)
		if err != nil {
			return 0
		}
		delete(v.deks, dekScope(tenantID, teamID))
		return n
	}
	scope := dekScope(tenantID, teamID)
	n := len(v.deks[scope])
	delete(v.deks, scope)
	return n
}

// ShredTenantKeys deletes every DEK for a tenant (all teams plus the
// tenant-level key). Returns the number of DEK versions destroyed.
// With a shared store, a store failure fails closed (0 returned,
// nothing deleted) as in ShredTeamKeys.
func (v *Vault) ShredTenantKeys(tenantID string) int {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.store != nil {
		n, err := v.store.DeleteTenantDEKs(tenantID)
		if err != nil {
			return 0
		}
		for scope := range v.deks {
			if strings.HasPrefix(scope, tenantID+"\x00") {
				delete(v.deks, scope)
			}
		}
		return n
	}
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
// With a shared store it reloads the scope first, so it reflects
// rotations made by other replicas.
func (v *Vault) DEKVersions(tenantID, teamID string) []int {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.store != nil {
		_ = v.loadScopeLocked(dekScope(tenantID, teamID))
	}
	var out []int
	for _, dv := range v.deks[dekScope(tenantID, teamID)] {
		out = append(out, dv.Version)
	}
	return out
}
