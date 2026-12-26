// Package secrets protects stored secrets with a master key kept outside the
// database.
package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

const keySize = 32

// Box encrypts secrets and hashes pairing codes.
type Box struct {
	aead     cipher.AEAD
	hashKey  []byte
	identity ed25519.PrivateKey
}

// LoadOrCreate reads the master key file, generating it on first start.
func LoadOrCreate(path string) (*Box, error) {
	key, err := os.ReadFile(path) //nolint:gosec // operator configured path
	if errors.Is(err, fs.ErrNotExist) {
		key, err = create(path)
	}
	if err != nil {
		return nil, fmt.Errorf("master key: %w", err)
	}
	if len(key) != keySize {
		return nil, fmt.Errorf("master key %s: want %d bytes, got %d", path, keySize, len(key))
	}
	return New(key)
}

// create writes a fresh key. A concurrent creator wins and its key is read.
func create(path string) ([]byte, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".master-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	key := make([]byte, keySize)
	_, _ = rand.Read(key)
	_, err = tmp.Write(key)
	if err := errors.Join(err, tmp.Sync(), tmp.Close()); err != nil {
		return nil, err
	}
	// Link fails when the file exists, so a key is never overwritten.
	if err := os.Link(tmp.Name(), path); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, err
	}
	return os.ReadFile(path) //nolint:gosec // operator configured path
}

// New builds a Box from a 32 byte master key.
func New(master []byte) (*Box, error) {
	block, err := aes.NewCipher(derive(master, "encrypt"))
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Box{
		aead: aead, hashKey: derive(master, "codes"),
		identity: ed25519.NewKeyFromSeed(derive(master, "identity")),
	}, nil
}

func derive(key []byte, label string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(label))
	return m.Sum(nil)
}

// IdentityKey is the public key that clients pin. It follows the master key,
// so it survives restarts and restores.
func (b *Box) IdentityKey() ed25519.PublicKey {
	return b.identity.Public().(ed25519.PublicKey) //nolint:forcetypeassert // Ed25519 keys always are
}

// Sign signs message with the identity key.
func (b *Box) Sign(message []byte) []byte { return ed25519.Sign(b.identity, message) }

// Seal returns nonce||ciphertext. purpose binds the value to its use.
func (b *Box) Seal(plain []byte, purpose string) []byte {
	nonce := make([]byte, b.aead.NonceSize())
	_, _ = rand.Read(nonce)
	return b.aead.Seal(nonce, nonce, plain, []byte(purpose))
}

// Open reverses Seal.
func (b *Box) Open(sealed []byte, purpose string) ([]byte, error) {
	n := b.aead.NonceSize()
	if len(sealed) < n {
		return nil, errors.New("open secret: too short")
	}
	plain, err := b.aead.Open(nil, sealed[:n], sealed[n:], []byte(purpose))
	if err != nil {
		return nil, fmt.Errorf("open secret (wrong master key?): %w", err)
	}
	return plain, nil
}

// HashCode is the keyed hash stored for short pairing codes.
func (b *Box) HashCode(code string) []byte {
	return derive(b.hashKey, code)
}
