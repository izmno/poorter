package keys

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
)

const (
	AlgRS256 = "RS256"
	AlgES256 = "ES256"
	AlgEdDSA = "EdDSA"

	rsaBits = 2048
)

// NormalizeAlgorithm maps a configured algorithm to the JOSE name. An empty
// value selects RS256.
func NormalizeAlgorithm(value string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "rs256":
		return AlgRS256, nil
	case "es256":
		return AlgES256, nil
	case "eddsa":
		return AlgEdDSA, nil
	default:
		return "", fmt.Errorf("invalid value for key %q", "keys.algorithm")
	}
}

type generatedKey struct {
	kid        string
	alg        string
	publicKey  string
	privateDER []byte
}

func generateKey(alg string) (*generatedKey, error) {
	kid, err := newKID()
	if err != nil {
		return nil, err
	}
	switch alg {
	case AlgRS256:
		priv, err := rsa.GenerateKey(rand.Reader, rsaBits)
		if err != nil {
			return nil, fmt.Errorf("cannot generate signing key")
		}
		return marshalGenerated(kid, alg, priv, &priv.PublicKey)
	case AlgES256:
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("cannot generate signing key")
		}
		return marshalGenerated(kid, alg, priv, &priv.PublicKey)
	case AlgEdDSA:
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("cannot generate signing key")
		}
		return marshalGenerated(kid, alg, priv, pub)
	default:
		return nil, fmt.Errorf("invalid value for key %q", "keys.algorithm")
	}
}

func marshalGenerated(kid, alg string, priv any, pub any) (*generatedKey, error) {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("cannot generate signing key")
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		Zero(der)
		return nil, fmt.Errorf("cannot generate signing key")
	}
	return &generatedKey{
		kid:        kid,
		alg:        alg,
		publicKey:  base64.StdEncoding.EncodeToString(pubDER),
		privateDER: der,
	}, nil
}

func newKID() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("cannot generate signing key")
	}
	return hex.EncodeToString(buf[:]), nil
}
