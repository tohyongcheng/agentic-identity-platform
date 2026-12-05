// Package vault implements envelope encryption for stored credentials.
// v0.1: a local KMS key (from AIP_MASTER_KEY, 32-byte hex) wraps per-tenant
// data keys with AES-256-GCM. Production deployments should point the
// KMS interface at AWS KMS / GCP KMS / Azure Key Vault / HSM (see docs).
// Plaintext refresh tokens exist only in broker memory, only to mint.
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
	"sync"
)

type Vault struct {
	mu     sync.Mutex
	master []byte
	deks   map[string][]byte // tenantID -> data encryption key
	keyID  string
}

// New creates a vault. masterKeyHex must be 64 hex chars (32 bytes).
// If empty, an ephemeral key is generated (dev only) and a warning is returned.
func New(masterKeyHex string) (*Vault, error) {
	if masterKeyHex == "" {
		k := make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, k); err != nil {
			return nil, err
		}
		return &Vault{master: k, deks: map[string][]byte{}, keyID: "local-dev-ephemeral"}, fmt.Errorf("WARNING: no AIP_MASTER_KEY set, using an ephemeral dev key — stored credentials will not survive restart")
	}
	b, err := hex.DecodeString(masterKeyHex)
	if err != nil || len(b) != 32 {
		return nil, errors.New("AIP_MASTER_KEY must be 64 hex chars (32 bytes)")
	}
	return &Vault{master: b, deks: map[string][]byte{}, keyID: "local-kms-v1"}, nil
}

func (v *Vault) KeyID() string { return v.keyID }

func (v *Vault) dek(tenantID string) ([]byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if k, ok := v.deks[tenantID]; ok {
		return k, nil
	}
	k := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, k); err != nil {
		return nil, err
	}
	v.deks[tenantID] = k
	return k, nil
}

func seal(key, plaintext []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	out := g.Seal(nonce, nonce, plaintext, nil)
	return base64.StdEncoding.EncodeToString(out), nil
}

func open(key []byte, encoded string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, err
	}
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

// EncryptRefresh encrypts a provider refresh token for a tenant.
func (v *Vault) EncryptRefresh(tenantID, plaintext string) (string, error) {
	k, err := v.dek(tenantID)
	if err != nil {
		return "", err
	}
	return seal(k, []byte(plaintext))
}

// DecryptRefresh decrypts a stored refresh token. Callers must not log or return it.
func (v *Vault) DecryptRefresh(tenantID, encoded string) (string, error) {
	k, err := v.dek(tenantID)
	if err != nil {
		return "", err
	}
	b, err := open(k, encoded)
	return string(b), err
}
