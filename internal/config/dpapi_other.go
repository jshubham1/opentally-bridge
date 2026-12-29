//go:build !windows

package config

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const (
	unixEnvelopeMagic = "OTCRED1\x00"
	unixKeyFileName   = ".ot-cred.key"
)

// protectSecret provides a 0600-protected AES-256-GCM fallback on macOS/Linux/CI
// where Windows DPAPI is unavailable.
func protectSecret(credPath string, plaintext []byte) ([]byte, error) {
	if len(plaintext) == 0 {
		return nil, errors.New("credstore: plaintext is empty")
	}

	key, err := loadOrCreateLocalKey(filepath.Dir(credPath))
	if err != nil {
		return nil, err
	}
	defer zeroBytes(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("credstore: new cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("credstore: new gcm: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("credstore: read nonce: %w", err)
	}

	sealed := gcm.Seal(nil, nonce, plaintext, []byte(unixEnvelopeMagic))
	out := make([]byte, 0, len(unixEnvelopeMagic)+len(nonce)+len(sealed))
	out = append(out, unixEnvelopeMagic...)
	out = append(out, nonce...)
	out = append(out, sealed...)
	return out, nil
}

// unprotectSecret decrypts and verifies a blob created by protectSecret.
func unprotectSecret(credPath string, blob []byte) ([]byte, error) {
	if len(blob) < len(unixEnvelopeMagic)+12+16 {
		return nil, errors.New("credstore: malformed credential blob")
	}
	if string(blob[:len(unixEnvelopeMagic)]) != unixEnvelopeMagic {
		return nil, errors.New("credstore: invalid credential magic")
	}

	keyPath := filepath.Join(filepath.Dir(credPath), unixKeyFileName)
	key, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("credstore: read local key: %w", err)
	}
	defer zeroBytes(key)
	if len(key) != 32 {
		return nil, errors.New("credstore: invalid local key length")
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("credstore: new cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("credstore: new gcm: %w", err)
	}

	nonceStart := len(unixEnvelopeMagic)
	nonceEnd := nonceStart + gcm.NonceSize()
	nonce := blob[nonceStart:nonceEnd]
	ciphertext := blob[nonceEnd:]

	plain, err := gcm.Open(nil, nonce, ciphertext, []byte(unixEnvelopeMagic))
	if err != nil {
		return nil, fmt.Errorf("credstore: decrypt failed: %w", err)
	}
	return plain, nil
}

func loadOrCreateLocalKey(dir string) ([]byte, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("credstore: mkdir %s: %w", dir, err)
	}
	keyPath := filepath.Join(dir, unixKeyFileName)
	if existing, err := os.ReadFile(keyPath); err == nil && len(existing) == 32 {
		return existing, nil
	}
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, fmt.Errorf("credstore: generate key: %w", err)
	}
	if err := writeFileAtomic(keyPath, key, 0o600); err != nil {
		return nil, fmt.Errorf("credstore: persist key: %w", err)
	}
	return key, nil
}
