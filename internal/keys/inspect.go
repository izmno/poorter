package keys

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"fmt"
)

func checkKeyParameters(parsed any, alg string) error {
	switch alg {
	case AlgRS256:
		key, ok := parsed.(*rsa.PrivateKey)
		if !ok {
			return fmt.Errorf("RS256 key is not RSA")
		}
		if key.N.BitLen() < rsaBits {
			return fmt.Errorf("RS256 key is smaller than %d bits", rsaBits)
		}
		return nil
	case AlgES256:
		key, ok := parsed.(*ecdsa.PrivateKey)
		if !ok {
			return fmt.Errorf("ES256 key is not ECDSA")
		}
		if key.Curve != elliptic.P256() {
			return fmt.Errorf("ES256 key is not on P-256")
		}
		return nil
	case AlgEdDSA:
		if _, ok := parsed.(ed25519.PrivateKey); !ok {
			return fmt.Errorf("EdDSA key is not Ed25519")
		}
		return nil
	default:
		return fmt.Errorf("unknown signing algorithm")
	}
}
