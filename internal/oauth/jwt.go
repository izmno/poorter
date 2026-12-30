package oauth

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"

	"github.com/izmno/poorter/internal/keys"
)

type jwtHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

func (h *Handler) signJWT(ctx context.Context, typ string, claims map[string]any) (string, string, error) {
	if h.signer == nil {
		return "", "", fmt.Errorf("signing key unavailable")
	}
	kid, alg, err := h.signer.CurrentKey(ctx)
	if err != nil {
		return "", "", err
	}
	header, err := json.Marshal(jwtHeader{Alg: alg, Kid: kid, Typ: typ})
	if err != nil {
		return "", "", err
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", "", err
	}
	signingInput := encodeJWTPart(header) + "." + encodeJWTPart(payload)
	sig, signedKID, signedAlg, err := h.signer.Sign(ctx, []byte(signingInput))
	if err != nil {
		return "", "", err
	}
	if signedKID != kid || signedAlg != alg {
		return "", "", fmt.Errorf("signing key unavailable")
	}
	return signingInput + "." + encodeJWTPart(sig), alg, nil
}

func encodeJWTPart(raw []byte) string {
	return base64.RawURLEncoding.EncodeToString(raw)
}

func accessTokenHash(alg, accessToken string) string {
	if alg == keys.AlgEdDSA {
		sum := sha512.Sum512([]byte(accessToken))
		return base64.RawURLEncoding.EncodeToString(sum[:32])
	}
	sum := sha256.Sum256([]byte(accessToken))
	return base64.RawURLEncoding.EncodeToString(sum[:16])
}
