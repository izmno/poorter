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

type signingSnapshot struct {
	kid string
	alg string
}

func (h *Handler) snapshotKey(ctx context.Context) (signingSnapshot, error) {
	if h.signer == nil {
		return signingSnapshot{}, fmt.Errorf("signing key unavailable")
	}
	kid, alg, err := h.signer.CurrentKey(ctx)
	if err != nil {
		return signingSnapshot{}, err
	}
	return signingSnapshot{kid: kid, alg: alg}, nil
}

func (h *Handler) signJWT(ctx context.Context, snap signingSnapshot, typ string, claims map[string]any) (string, error) {
	if h.signer == nil || snap.kid == "" || snap.alg == "" {
		return "", fmt.Errorf("signing key unavailable")
	}
	header, err := json.Marshal(jwtHeader{Alg: snap.alg, Kid: snap.kid, Typ: typ})
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signingInput := encodeJWTPart(header) + "." + encodeJWTPart(payload)
	sig, alg, err := h.signer.SignKID(ctx, snap.kid, []byte(signingInput))
	if err != nil {
		return "", err
	}
	if alg != snap.alg {
		return "", fmt.Errorf("signing key unavailable")
	}
	return signingInput + "." + encodeJWTPart(sig), nil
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
