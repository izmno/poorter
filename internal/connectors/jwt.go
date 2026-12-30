package connectors

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"time"
)

const clockSkew = 60 * time.Second

type jwkSet struct {
	Keys []jwk `json:"keys"`
}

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

type jwtHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

func validateIDToken(raw, issuer, audience, nonce string, keys jwkSet, now time.Time) (map[string]any, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("id token is malformed")
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("id token header is malformed")
	}
	var header jwtHeader
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		return nil, fmt.Errorf("id token header is malformed")
	}
	if header.Alg == "" || strings.EqualFold(header.Alg, "none") {
		return nil, fmt.Errorf("id token algorithm is refused")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("id token payload is malformed")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("id token signature is malformed")
	}
	if err := verifyJWTSignature(header, parts[0]+"."+parts[1], sig, keys); err != nil {
		return nil, err
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, fmt.Errorf("id token claims are malformed")
	}
	iss, _ := claims["iss"].(string)
	if iss != issuer {
		return nil, fmt.Errorf("id token issuer mismatch")
	}
	audiences := audienceValues(claims["aud"])
	if !audienceContains(claims["aud"], audience) {
		return nil, fmt.Errorf("id token audience mismatch")
	}
	azp, _ := claims["azp"].(string)
	if len(audiences) > 1 {
		if azp == "" || azp != audience {
			return nil, fmt.Errorf("id token authorized party mismatch")
		}
	} else if azp != "" && azp != audience {
		return nil, fmt.Errorf("id token authorized party mismatch")
	}
	gotNonce, _ := claims["nonce"].(string)
	if gotNonce != nonce {
		return nil, fmt.Errorf("id token nonce mismatch")
	}
	exp, ok := numericDate(claims["exp"])
	if !ok || !now.Before(exp.Add(clockSkew)) {
		return nil, fmt.Errorf("id token is expired")
	}
	if iat, ok := numericDate(claims["iat"]); ok && iat.After(now.Add(clockSkew)) {
		return nil, fmt.Errorf("id token issued-at is invalid")
	}
	if nbf, ok := numericDate(claims["nbf"]); ok && now.Add(clockSkew).Before(nbf) {
		return nil, fmt.Errorf("id token is not yet valid")
	}
	return claims, nil
}

func verifyJWTSignature(header jwtHeader, signingInput string, sig []byte, keys jwkSet) error {
	candidates := keys.Keys
	if header.Kid != "" {
		var matched []jwk
		for _, key := range keys.Keys {
			if key.Kid == header.Kid {
				matched = append(matched, key)
			}
		}
		if len(matched) == 0 {
			return fmt.Errorf("id token signing key is unknown")
		}
		candidates = matched
	}
	var last error
	for _, key := range candidates {
		if key.Alg != "" && key.Alg != header.Alg {
			continue
		}
		if err := verifyWithKey(header.Alg, key, signingInput, sig); err != nil {
			last = err
			continue
		}
		return nil
	}
	if last != nil {
		return last
	}
	return fmt.Errorf("id token signature is invalid")
}

func verifyWithKey(alg string, key jwk, signingInput string, sig []byte) error {
	switch alg {
	case "RS256":
		pub, err := rsaPublicKey(key)
		if err != nil {
			return err
		}
		sum := sha256.Sum256([]byte(signingInput))
		if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig); err != nil {
			return fmt.Errorf("id token signature is invalid")
		}
		return nil
	case "ES256":
		pub, err := ecdsaPublicKey(key)
		if err != nil {
			return err
		}
		if len(sig) != 64 {
			return fmt.Errorf("id token signature is invalid")
		}
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		sum := sha256.Sum256([]byte(signingInput))
		if !ecdsa.Verify(pub, sum[:], r, s) {
			return fmt.Errorf("id token signature is invalid")
		}
		return nil
	case "EdDSA":
		pub, err := ed25519PublicKey(key)
		if err != nil {
			return err
		}
		if !ed25519.Verify(pub, []byte(signingInput), sig) {
			return fmt.Errorf("id token signature is invalid")
		}
		return nil
	default:
		return fmt.Errorf("id token algorithm is refused")
	}
}

func rsaPublicKey(key jwk) (*rsa.PublicKey, error) {
	if key.Kty != "RSA" {
		return nil, fmt.Errorf("id token signing key is invalid")
	}
	nBytes, err := base64.RawURLEncoding.DecodeString(key.N)
	if err != nil {
		return nil, fmt.Errorf("id token signing key is invalid")
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(key.E)
	if err != nil {
		return nil, fmt.Errorf("id token signing key is invalid")
	}
	e := 0
	for _, b := range eBytes {
		e = e<<8 + int(b)
	}
	if e == 0 {
		return nil, fmt.Errorf("id token signing key is invalid")
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(nBytes), E: e}, nil
}

func ecdsaPublicKey(key jwk) (*ecdsa.PublicKey, error) {
	if key.Kty != "EC" || key.Crv != "P-256" {
		return nil, fmt.Errorf("id token signing key is invalid")
	}
	xBytes, err := base64.RawURLEncoding.DecodeString(key.X)
	if err != nil {
		return nil, fmt.Errorf("id token signing key is invalid")
	}
	yBytes, err := base64.RawURLEncoding.DecodeString(key.Y)
	if err != nil {
		return nil, fmt.Errorf("id token signing key is invalid")
	}
	if len(xBytes) > 32 || len(yBytes) > 32 {
		return nil, fmt.Errorf("id token signing key is invalid")
	}
	uncompressed := make([]byte, 65)
	uncompressed[0] = 0x04
	copy(uncompressed[1+32-len(xBytes):33], xBytes)
	copy(uncompressed[33+32-len(yBytes):], yBytes)
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), uncompressed)
	if err != nil {
		return nil, fmt.Errorf("id token signing key is invalid")
	}
	return pub, nil
}

func ed25519PublicKey(key jwk) (ed25519.PublicKey, error) {
	if key.Kty != "OKP" || key.Crv != "Ed25519" {
		return nil, fmt.Errorf("id token signing key is invalid")
	}
	xBytes, err := base64.RawURLEncoding.DecodeString(key.X)
	if err != nil {
		return nil, fmt.Errorf("id token signing key is invalid")
	}
	if len(xBytes) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("id token signing key is invalid")
	}
	return ed25519.PublicKey(xBytes), nil
}

func audienceValues(aud any) []string {
	switch value := aud.(type) {
	case string:
		if value == "" {
			return nil
		}
		return []string{value}
	case []any:
		var out []string
		for _, item := range value {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func audienceContains(aud any, want string) bool {
	for _, value := range audienceValues(aud) {
		if value == want {
			return true
		}
	}
	return false
}

func numericDate(value any) (time.Time, bool) {
	switch n := value.(type) {
	case float64:
		return time.Unix(int64(n), 0).UTC(), true
	case json.Number:
		i, err := n.Int64()
		if err != nil {
			return time.Time{}, false
		}
		return time.Unix(i, 0).UTC(), true
	default:
		return time.Time{}, false
	}
}
