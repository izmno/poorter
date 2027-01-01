package oidc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"strings"
	"time"

	"github.com/izmno/poorter/internal/store"
)

const (
	userinfoNoStore  = "no-store"
	accessTokenType  = "at+jwt"
	bearerScheme     = "Bearer"
	maxUserinfoBody  = 64 << 10
	futureClockSkew  = 60 * time.Second
	wwwAuthenticate  = "WWW-Authenticate"
	invalidTokenAuth = `Bearer error="invalid_token"`
	missingTokenAuth = "Bearer"
	scopeDeniedAuth  = `Bearer error="insufficient_scope"`
)

type userinfoBody struct {
	Sub           string `json:"sub"`
	Name          string `json:"name,omitempty"`
	Email         string `json:"email,omitempty"`
	EmailVerified *bool  `json:"email_verified,omitempty"`
}

type accessTokenHeader struct {
	Alg  string          `json:"alg"`
	Kid  string          `json:"kid"`
	Typ  string          `json:"typ"`
	Crit json.RawMessage `json:"crit"`
}

type accessTokenClaims struct {
	Iss   string          `json:"iss"`
	Sub   string          `json:"sub"`
	Aud   json.RawMessage `json:"aud"`
	Exp   *float64        `json:"exp"`
	Iat   *float64        `json:"iat"`
	Nbf   *float64        `json:"nbf"`
	JTI   string          `json:"jti"`
	Scope string          `json:"scope"`
}

func (h *Handler) serveUserinfo(w http.ResponseWriter, r *http.Request) {
	setUserinfoHeaders(w)
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, maxUserinfoBody)
	}

	token, source := bearerToken(r)
	if source == tokenMissing {
		writeUserinfoAuthError(w, http.StatusUnauthorized, missingTokenAuth)
		return
	}
	if source != tokenHeader {
		writeUserinfoAuthError(w, http.StatusUnauthorized, invalidTokenAuth)
		return
	}

	claims, err := h.validateAccessToken(r.Context(), token)
	if err != nil {
		if errors.Is(err, errUserinfoUnavailable) {
			http.Error(w, "userinfo unavailable", http.StatusInternalServerError)
			return
		}
		writeUserinfoAuthError(w, http.StatusUnauthorized, invalidTokenAuth)
		return
	}
	if !scopeContains(claims.Scope, "openid") {
		writeUserinfoAuthError(w, http.StatusForbidden, scopeDeniedAuth)
		return
	}

	body := userinfoBody{Sub: claims.Sub}
	if h.users != nil && (scopeContains(claims.Scope, "profile") || scopeContains(claims.Scope, "email")) {
		profile, lookupErr := h.users.LookupUser(r.Context(), claims.Sub)
		if lookupErr != nil {
			http.Error(w, "userinfo unavailable", http.StatusInternalServerError)
			return
		}
		if scopeContains(claims.Scope, "profile") {
			body.Name = profile.Name
		}
		if scopeContains(claims.Scope, "email") {
			body.Email = profile.Email
			verified := profile.EmailVerified
			body.EmailVerified = &verified
		}
	}

	w.Header().Set("Content-Type", jsonContentType)
	w.WriteHeader(http.StatusOK)
	enc := json.NewEncoder(w)
	_ = enc.Encode(body)
}

type tokenSource int

const (
	tokenMissing tokenSource = iota
	tokenHeader
	tokenRefused
)

func bearerToken(r *http.Request) (string, tokenSource) {
	if header := strings.TrimSpace(r.Header.Get("Authorization")); header != "" {
		scheme, value, ok := strings.Cut(header, " ")
		if ok && strings.EqualFold(scheme, bearerScheme) {
			token := strings.TrimSpace(value)
			if token != "" && !strings.Contains(token, " ") {
				return token, tokenHeader
			}
		}
		return "", tokenMissing
	}
	if r.URL != nil && r.URL.Query().Get("access_token") != "" {
		return "", tokenRefused
	}
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err == nil && r.PostForm.Get("access_token") != "" {
			return "", tokenRefused
		}
	}
	return "", tokenMissing
}

var errUserinfoUnavailable = errors.New("userinfo unavailable")
var errInvalidAccessToken = errors.New("invalid access token")

func (h *Handler) validateAccessToken(ctx context.Context, raw string) (accessTokenClaims, error) {
	header, claims, signingInput, sig, err := parseCompactJWT(raw)
	if err != nil {
		return accessTokenClaims{}, errInvalidAccessToken
	}
	if header.Typ != accessTokenType {
		return accessTokenClaims{}, errInvalidAccessToken
	}
	if header.Alg == "" || strings.EqualFold(header.Alg, "none") || header.Kid == "" {
		return accessTokenClaims{}, errInvalidAccessToken
	}
	if len(header.Crit) > 0 && string(header.Crit) != "null" {
		return accessTokenClaims{}, errInvalidAccessToken
	}

	key, err := h.publishedKey(ctx, header.Kid)
	if err != nil {
		if errors.Is(err, errUserinfoUnavailable) {
			return accessTokenClaims{}, err
		}
		return accessTokenClaims{}, errInvalidAccessToken
	}
	if header.Alg != key.alg {
		return accessTokenClaims{}, errInvalidAccessToken
	}
	if err := verifyJWTSignature(key, header.Alg, signingInput, sig); err != nil {
		return accessTokenClaims{}, errInvalidAccessToken
	}

	now := h.now()
	if claims.Iss != strings.TrimRight(h.issuer, "/") {
		return accessTokenClaims{}, errInvalidAccessToken
	}
	if !audienceContains(claims.Aud, h.audience) {
		return accessTokenClaims{}, errInvalidAccessToken
	}
	if claims.Sub == "" || claims.JTI == "" || claims.Exp == nil {
		return accessTokenClaims{}, errInvalidAccessToken
	}
	if !now.Before(unixTime(*claims.Exp)) {
		return accessTokenClaims{}, errInvalidAccessToken
	}
	if claims.Nbf != nil && now.Add(futureClockSkew).Before(unixTime(*claims.Nbf)) {
		return accessTokenClaims{}, errInvalidAccessToken
	}
	if claims.Iat != nil && now.Add(futureClockSkew).Before(unixTime(*claims.Iat)) {
		return accessTokenClaims{}, errInvalidAccessToken
	}

	if h.tokens == nil {
		return accessTokenClaims{}, errUserinfoUnavailable
	}
	revoked, err := h.tokens.AccessTokenRevoked(ctx, claims.JTI)
	if err != nil {
		if errors.Is(err, store.ErrAccessTokenNotFound) {
			return accessTokenClaims{}, errInvalidAccessToken
		}
		return accessTokenClaims{}, errUserinfoUnavailable
	}
	if revoked {
		return accessTokenClaims{}, errInvalidAccessToken
	}
	return claims, nil
}

type publishedVerifyKey struct {
	alg string
	pub crypto.PublicKey
}

func (h *Handler) publishedKey(ctx context.Context, kid string) (publishedVerifyKey, error) {
	if h.keys == nil {
		return publishedVerifyKey{}, errUserinfoUnavailable
	}
	records, err := h.keys.ListPublishedKeyRecords(ctx)
	if err != nil {
		return publishedVerifyKey{}, errUserinfoUnavailable
	}
	now := h.now()
	for _, record := range records {
		if record.Kid != kid || !publishRecord(record, now, h.overlap) {
			continue
		}
		pub, err := parsePublishedPublicKey(record)
		if err != nil {
			return publishedVerifyKey{}, errInvalidAccessToken
		}
		return publishedVerifyKey{alg: record.Alg, pub: pub}, nil
	}
	return publishedVerifyKey{}, errInvalidAccessToken
}

func parsePublishedPublicKey(record store.PublishedKeyRecord) (crypto.PublicKey, error) {
	der, err := base64.StdEncoding.DecodeString(record.PublicKey)
	if err != nil {
		return nil, err
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	switch pub := parsed.(type) {
	case *rsa.PublicKey:
		if record.Alg != "RS256" {
			return nil, errInvalidAccessToken
		}
		return pub, nil
	case *ecdsa.PublicKey:
		if record.Alg != "ES256" || pub.Curve != elliptic.P256() {
			return nil, errInvalidAccessToken
		}
		return pub, nil
	case ed25519.PublicKey:
		if record.Alg != "EdDSA" {
			return nil, errInvalidAccessToken
		}
		return pub, nil
	default:
		return nil, errInvalidAccessToken
	}
}

func parseCompactJWT(raw string) (accessTokenHeader, accessTokenClaims, string, []byte, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return accessTokenHeader{}, accessTokenClaims{}, "", nil, errInvalidAccessToken
	}
	headerRaw, err := decodeJWTPart(parts[0])
	if err != nil {
		return accessTokenHeader{}, accessTokenClaims{}, "", nil, err
	}
	payloadRaw, err := decodeJWTPart(parts[1])
	if err != nil {
		return accessTokenHeader{}, accessTokenClaims{}, "", nil, err
	}
	sig, err := decodeJWTPart(parts[2])
	if err != nil {
		return accessTokenHeader{}, accessTokenClaims{}, "", nil, err
	}
	var header accessTokenHeader
	if err := json.Unmarshal(headerRaw, &header); err != nil {
		return accessTokenHeader{}, accessTokenClaims{}, "", nil, err
	}
	var claims accessTokenClaims
	if err := json.Unmarshal(payloadRaw, &claims); err != nil {
		return accessTokenHeader{}, accessTokenClaims{}, "", nil, err
	}
	return header, claims, parts[0] + "." + parts[1], sig, nil
}

func decodeJWTPart(part string) ([]byte, error) {
	if strings.ContainsAny(part, "+/=") {
		return nil, errInvalidAccessToken
	}
	return base64.RawURLEncoding.DecodeString(part)
}

func verifyJWTSignature(key publishedVerifyKey, alg, signingInput string, sig []byte) error {
	switch alg {
	case "RS256":
		pub, ok := key.pub.(*rsa.PublicKey)
		if !ok {
			return errInvalidAccessToken
		}
		sum := sha256.Sum256([]byte(signingInput))
		return rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig)
	case "ES256":
		pub, ok := key.pub.(*ecdsa.PublicKey)
		if !ok || len(sig) != 64 {
			return errInvalidAccessToken
		}
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		sum := sha256.Sum256([]byte(signingInput))
		if !ecdsa.Verify(pub, sum[:], r, s) {
			return errInvalidAccessToken
		}
		return nil
	case "EdDSA":
		pub, ok := key.pub.(ed25519.PublicKey)
		if !ok || !ed25519.Verify(pub, []byte(signingInput), sig) {
			return errInvalidAccessToken
		}
		return nil
	default:
		return errInvalidAccessToken
	}
}

func audienceContains(raw json.RawMessage, want string) bool {
	if len(raw) == 0 || want == "" {
		return false
	}
	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		return single == want
	}
	var many []string
	if err := json.Unmarshal(raw, &many); err != nil {
		return false
	}
	for _, value := range many {
		if value == want {
			return true
		}
	}
	return false
}

func unixTime(sec float64) time.Time {
	return time.Unix(int64(sec), 0).UTC()
}

func scopeContains(scope, want string) bool {
	for _, part := range strings.Fields(scope) {
		if part == want {
			return true
		}
	}
	return false
}

func setUserinfoHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", userinfoNoStore)
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
}

func writeUserinfoAuthError(w http.ResponseWriter, status int, authenticate string) {
	setUserinfoHeaders(w)
	w.Header().Set(wwwAuthenticate, authenticate)
	w.WriteHeader(status)
}
