// Package keys generates signing keys and stores the private half encrypted
// under a master key. Private keys, master keys and plaintext never leave
// this package unencrypted except in memory during generation and rotation.
package keys

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/izmno/poorter/internal/store"
)

var (
	// ErrKeyExists is returned when generate is asked to create a second first key.
	ErrKeyExists = errors.New("a signing key already exists; use keys rotate")
	// ErrNoActiveKey is returned when rotate is asked to run before generate.
	ErrNoActiveKey = errors.New("no active signing key; use keys generate")
	// ErrDecrypt is returned when stored keys cannot be opened with the master key.
	ErrDecrypt = errDecrypt
)

// Backend is the signing-key persistence used by generate and rotate.
type Backend interface {
	ListSigningKeys(ctx context.Context) ([]store.SigningKey, error)
	CountSigningKeys(ctx context.Context) (int, error)
	InsertFirstSigningKey(ctx context.Context, key store.SigningKey) error
	InsertNextSigningKey(ctx context.Context, key store.SigningKey) error
}

// Generate creates the first signing key, stores it encrypted, and returns
// the key id and algorithm. It refuses if any signing key is already stored.
func Generate(ctx context.Context, db Backend, masterKey []byte, algorithm string) (kid, alg string, err error) {
	alg, err = NormalizeAlgorithm(algorithm)
	if err != nil {
		return "", "", err
	}
	count, err := db.CountSigningKeys(ctx)
	if err != nil {
		return "", "", err
	}
	if count > 0 {
		return "", "", ErrKeyExists
	}
	record, err := encryptedRecord(masterKey, alg, true)
	if err != nil {
		return "", "", err
	}
	if err := db.InsertFirstSigningKey(ctx, record); err != nil {
		if errors.Is(err, store.ErrSigningKeyExists) {
			return "", "", ErrKeyExists
		}
		return "", "", err
	}
	return record.Kid, record.Alg, nil
}

// Rotate creates a next signing key that is stored but not used for signing.
// Existing keys must decrypt with masterKey. The active key is left unchanged.
func Rotate(ctx context.Context, db Backend, masterKey []byte, algorithm string) (kid, alg string, err error) {
	alg, err = NormalizeAlgorithm(algorithm)
	if err != nil {
		return "", "", err
	}
	stored, err := db.ListSigningKeys(ctx)
	if err != nil {
		return "", "", err
	}
	active := false
	for _, key := range stored {
		plain, err := decryptPrivateKey(masterKey, key.Kid, key.PrivateKey)
		if err != nil {
			return "", "", ErrDecrypt
		}
		Zero(plain)
		if key.Signing {
			active = true
		}
	}
	if !active {
		return "", "", ErrNoActiveKey
	}
	record, err := encryptedRecord(masterKey, alg, false)
	if err != nil {
		return "", "", err
	}
	if err := db.InsertNextSigningKey(ctx, record); err != nil {
		return "", "", err
	}
	return record.Kid, record.Alg, nil
}

func encryptedRecord(masterKey []byte, alg string, signing bool) (store.SigningKey, error) {
	generated, err := generateKey(alg)
	if err != nil {
		return store.SigningKey{}, err
	}
	defer Zero(generated.privateDER)
	sealed, err := encryptPrivateKey(masterKey, generated.kid, generated.privateDER)
	if err != nil {
		return store.SigningKey{}, err
	}
	return store.SigningKey{
		Kid:        generated.kid,
		Alg:        generated.alg,
		Signing:    signing,
		PublicKey:  generated.publicKey,
		PrivateKey: sealed,
	}, nil
}

// InspectPrivateKey decrypts a stored private key and reports its algorithm
// parameters. It is used by tests. The plaintext is zeroed before return.
func InspectPrivateKey(masterKey []byte, kid, stored, alg string) error {
	plain, err := decryptPrivateKey(masterKey, kid, stored)
	if err != nil {
		return err
	}
	defer Zero(plain)
	parsed, err := x509.ParsePKCS8PrivateKey(plain)
	if err != nil {
		return fmt.Errorf("stored signing key is not a private key")
	}
	return checkKeyParameters(parsed, alg)
}
