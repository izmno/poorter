package oidc

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"math/big"
	"time"

	"github.com/izmno/poorter/internal/store"
)

type jwksDocument struct {
	Keys []jwk `json:"keys"`
}

// jwk is a public JSON Web Key. Private members are omitted from the type
// so they cannot be encoded by accident.
type jwk struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
}

func publishedJWKs(records []store.PublishedKeyRecord, now time.Time, overlap time.Duration) ([]jwk, error) {
	out := make([]jwk, 0, len(records))
	for _, record := range records {
		if !publishRecord(record, now, overlap) {
			continue
		}
		key, err := publicJWK(record)
		if err != nil {
			return nil, err
		}
		out = append(out, key)
	}
	return out, nil
}

func publishRecord(record store.PublishedKeyRecord, now time.Time, overlap time.Duration) bool {
	if record.RetiredAt.IsZero() {
		return true
	}
	return now.Before(record.RetiredAt.Add(overlap))
}

func publicJWK(record store.PublishedKeyRecord) (jwk, error) {
	der, err := base64.StdEncoding.DecodeString(record.PublicKey)
	if err != nil {
		return jwk{}, fmt.Errorf("stored public key is invalid")
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return jwk{}, fmt.Errorf("stored public key is invalid")
	}
	key := jwk{
		Use: "sig",
		Alg: record.Alg,
		Kid: record.Kid,
	}
	switch pub := parsed.(type) {
	case *rsa.PublicKey:
		if record.Alg != "RS256" {
			return jwk{}, fmt.Errorf("stored public key is invalid")
		}
		key.Kty = "RSA"
		key.N = base64.RawURLEncoding.EncodeToString(pub.N.Bytes())
		key.E = base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes())
	case *ecdsa.PublicKey:
		if record.Alg != "ES256" || pub.Curve != elliptic.P256() {
			return jwk{}, fmt.Errorf("stored public key is invalid")
		}
		raw, err := pub.Bytes()
		if err != nil || len(raw) != 65 || raw[0] != 0x04 {
			return jwk{}, fmt.Errorf("stored public key is invalid")
		}
		key.Kty = "EC"
		key.Crv = "P-256"
		key.X = base64.RawURLEncoding.EncodeToString(raw[1:33])
		key.Y = base64.RawURLEncoding.EncodeToString(raw[33:])
	case ed25519.PublicKey:
		if record.Alg != "EdDSA" {
			return jwk{}, fmt.Errorf("stored public key is invalid")
		}
		key.Kty = "OKP"
		key.Crv = "Ed25519"
		key.X = base64.RawURLEncoding.EncodeToString(pub)
	default:
		return jwk{}, fmt.Errorf("stored public key is invalid")
	}
	if key.Kid == "" || key.Kty == "" {
		return jwk{}, fmt.Errorf("stored public key is invalid")
	}
	return key, nil
}
