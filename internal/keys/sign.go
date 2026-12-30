package keys

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"math/big"

	"github.com/izmno/poorter/internal/store"
)

// KeyLoader loads stored signing keys, including encrypted private keys.
type KeyLoader interface {
	ListSigningKeys(ctx context.Context) ([]store.SigningKey, error)
}

// Signer signs token material with the active signing key. Private keys stay
// inside this package.
type Signer struct {
	keys   KeyLoader
	master []byte
}

// NewSigner returns a signer that decrypts the active key with masterKey.
// The caller may zero masterKey after this call; the signer keeps a copy.
func NewSigner(keys KeyLoader, masterKey []byte) *Signer {
	copied := make([]byte, len(masterKey))
	copy(copied, masterKey)
	return &Signer{keys: keys, master: copied}
}

// CurrentKey returns the active signing key id and algorithm.
func (s *Signer) CurrentKey(ctx context.Context) (kid, alg string, err error) {
	if s == nil || s.keys == nil {
		return "", "", fmt.Errorf("signing key unavailable")
	}
	stored, err := s.keys.ListSigningKeys(ctx)
	if err != nil {
		return "", "", fmt.Errorf("signing key unavailable")
	}
	for _, key := range stored {
		if key.Signing {
			return key.Kid, key.Alg, nil
		}
	}
	return "", "", fmt.Errorf("signing key unavailable")
}

// Sign signs input with the current signing key and returns the JOSE
// signature bytes, key id and algorithm.
func (s *Signer) Sign(ctx context.Context, input []byte) (signature []byte, kid, alg string, err error) {
	if s == nil || s.keys == nil || len(s.master) == 0 {
		return nil, "", "", fmt.Errorf("signing key unavailable")
	}
	stored, err := s.keys.ListSigningKeys(ctx)
	if err != nil {
		return nil, "", "", fmt.Errorf("signing key unavailable")
	}
	var active store.SigningKey
	found := false
	for _, key := range stored {
		if key.Signing {
			active = key
			found = true
			break
		}
	}
	if !found {
		return nil, "", "", fmt.Errorf("signing key unavailable")
	}
	plain, err := decryptPrivateKey(s.master, active.Kid, active.PrivateKey)
	if err != nil {
		return nil, "", "", ErrDecrypt
	}
	defer Zero(plain)
	parsed, err := x509.ParsePKCS8PrivateKey(plain)
	if err != nil {
		return nil, "", "", fmt.Errorf("signing key unavailable")
	}
	defer clearParsedPrivateKey(parsed)
	sig, err := signWithKey(parsed, active.Alg, input)
	if err != nil {
		return nil, "", "", err
	}
	return sig, active.Kid, active.Alg, nil
}

// SignKID signs input with the stored key identified by kid, even if that key
// is no longer the active signing key. Token issuance uses this so an access
// token and ID token stay on one key snapshot across a rotation.
func (s *Signer) SignKID(ctx context.Context, kid string, input []byte) (signature []byte, alg string, err error) {
	if s == nil || s.keys == nil || len(s.master) == 0 || kid == "" {
		return nil, "", fmt.Errorf("signing key unavailable")
	}
	stored, err := s.keys.ListSigningKeys(ctx)
	if err != nil {
		return nil, "", fmt.Errorf("signing key unavailable")
	}
	for _, key := range stored {
		if key.Kid != kid {
			continue
		}
		plain, err := decryptPrivateKey(s.master, key.Kid, key.PrivateKey)
		if err != nil {
			return nil, "", ErrDecrypt
		}
		parsed, err := x509.ParsePKCS8PrivateKey(plain)
		Zero(plain)
		if err != nil {
			return nil, "", fmt.Errorf("signing key unavailable")
		}
		sig, err := signWithKey(parsed, key.Alg, input)
		clearParsedPrivateKey(parsed)
		if err != nil {
			return nil, "", err
		}
		return sig, key.Alg, nil
	}
	return nil, "", fmt.Errorf("signing key unavailable")
}

func signWithKey(parsed any, alg string, input []byte) ([]byte, error) {
	switch alg {
	case AlgRS256:
		key, ok := parsed.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("signing key unavailable")
		}
		sum := sha256.Sum256(input)
		sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
		if err != nil {
			return nil, fmt.Errorf("cannot sign token")
		}
		return sig, nil
	case AlgES256:
		key, ok := parsed.(*ecdsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("signing key unavailable")
		}
		sum := sha256.Sum256(input)
		sig, err := ecdsa.SignASN1(rand.Reader, key, sum[:])
		if err != nil {
			return nil, fmt.Errorf("cannot sign token")
		}
		return ecdsaRawSignature(sig)
	case AlgEdDSA:
		key, ok := parsed.(ed25519.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("signing key unavailable")
		}
		return ed25519.Sign(key, input), nil
	default:
		return nil, fmt.Errorf("signing key unavailable")
	}
}

func ecdsaRawSignature(sig []byte) ([]byte, error) {
	var parsed struct {
		R, S *big.Int
	}
	if _, err := asn1.Unmarshal(sig, &parsed); err != nil || parsed.R == nil || parsed.S == nil {
		return nil, fmt.Errorf("cannot sign token")
	}
	out := make([]byte, 64)
	parsed.R.FillBytes(out[:32])
	parsed.S.FillBytes(out[32:])
	return out, nil
}
