package oauth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"time"
	"unicode/utf8"

	"github.com/izmno/poorter/internal/clients"
	"github.com/izmno/poorter/internal/store"
)

const (
	maxTokenBodyBytes = 64 << 10
	pkceVerifierMin   = 43
	pkceVerifierMax   = 128
	tokenJSONType     = "application/json"
	accessTokenTyp    = "at+jwt"
	idTokenTyp        = "JWT"
)

type tokenSuccessBody struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int64  `json:"expires_in"`
	IDToken     string `json:"id_token,omitempty"`
	Scope       string `json:"scope"`
}

type tokenErrorBody struct {
	Error string `json:"error"`
}

func (h *Handler) serveToken(w http.ResponseWriter, r *http.Request) {
	setTokenHeaders(w)
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeTokenError(w, http.StatusMethodNotAllowed, "invalid_request", false)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxTokenBodyBytes)
	if err := r.ParseForm(); err != nil {
		writeTokenError(w, http.StatusBadRequest, "invalid_request", false)
		return
	}
	if duplicatedTokenParam(r.PostForm) {
		writeTokenError(w, http.StatusBadRequest, "invalid_request", false)
		return
	}

	grantType, hasGrant := formValue(r.PostForm, "grant_type")
	if !hasGrant || grantType == "" {
		writeTokenError(w, http.StatusBadRequest, "invalid_request", false)
		return
	}
	if grantType != "authorization_code" {
		writeTokenError(w, http.StatusBadRequest, "unsupported_grant_type", false)
		return
	}

	client, usedBasic, authErr := h.authenticateTokenClient(r)
	if authErr != "" {
		writeTokenError(w, http.StatusUnauthorized, "invalid_client", usedBasic)
		return
	}

	code, hasCode := formValue(r.PostForm, "code")
	redirectURI, hasRedirect := formValue(r.PostForm, "redirect_uri")
	verifier, hasVerifier := formValue(r.PostForm, "code_verifier")
	if !hasCode || code == "" || !hasRedirect || redirectURI == "" {
		writeTokenError(w, http.StatusBadRequest, "invalid_request", false)
		return
	}
	if !hasVerifier || verifier == "" || !validCodeVerifier(verifier) {
		writeTokenError(w, http.StatusBadRequest, "invalid_grant", false)
		return
	}

	if h.codes == nil {
		writeTokenError(w, http.StatusBadRequest, "invalid_grant", false)
		return
	}
	now := h.now()
	rec, err := Consume(r.Context(), h.codes, code, now)
	if err != nil {
		if errors.Is(err, store.ErrAuthorizationCodeReplay) || errors.Is(err, store.ErrAuthorizationCodeRevoked) {
			h.revokeIssuedTokens(r, rec.CodeHash, now)
		}
		writeTokenError(w, http.StatusBadRequest, "invalid_grant", false)
		return
	}

	if rec.ClientID != client.ID || rec.RedirectURI != redirectURI {
		writeTokenError(w, http.StatusBadRequest, "invalid_grant", false)
		return
	}
	if !pkceMatches(verifier, rec.CodeChallenge) {
		writeTokenError(w, http.StatusBadRequest, "invalid_grant", false)
		return
	}

	accessToken, idToken, jti, expiresIn, err := h.issueTokens(r, rec, client.ID, now)
	if err != nil {
		writeTokenError(w, http.StatusBadRequest, "invalid_grant", false)
		return
	}
	if h.tokens != nil {
		if err := h.tokens.InsertAccessToken(r.Context(), store.AccessToken{
			JTI:       jti,
			CodeHash:  rec.CodeHash,
			ExpiresAt: now.Add(h.accessTokenLifetime),
		}); err != nil {
			writeTokenError(w, http.StatusBadRequest, "invalid_grant", false)
			return
		}
		if stored, getErr := h.codes.GetAuthorizationCode(r.Context(), rec.CodeHash); getErr == nil && !stored.RevokedAt.IsZero() {
			_ = h.tokens.RevokeAccessTokensForCode(r.Context(), rec.CodeHash, now)
		}
	}

	body := tokenSuccessBody{
		AccessToken: accessToken,
		TokenType:   "Bearer",
		ExpiresIn:   expiresIn,
		Scope:       rec.Scope,
	}
	if idToken != "" {
		body.IDToken = idToken
	}
	writeTokenJSON(w, http.StatusOK, body)
}

func (h *Handler) authenticateTokenClient(r *http.Request) (clients.Client, bool, string) {
	basicID, basicSecret, hasBasic := r.BasicAuth()
	formID, _ := formValue(r.PostForm, "client_id")
	formSecret, hasFormSecret := formValue(r.PostForm, "client_secret")
	if hasBasic && hasFormSecret {
		return clients.Client{}, true, "invalid_client"
	}

	clientID := formID
	secret := formSecret
	if hasBasic {
		decodedID, err := url.QueryUnescape(basicID)
		if err != nil {
			return clients.Client{}, true, "invalid_client"
		}
		decodedSecret, err := url.QueryUnescape(basicSecret)
		if err != nil {
			return clients.Client{}, true, "invalid_client"
		}
		if formID != "" && formID != decodedID {
			return clients.Client{}, true, "invalid_client"
		}
		clientID = decodedID
		secret = decodedSecret
		hasFormSecret = true
	}
	if clientID == "" || h.clients == nil {
		return clients.Client{}, hasBasic, "invalid_client"
	}
	client, err := h.clients.Resolve(r.Context(), clientID)
	if err != nil {
		return clients.Client{}, hasBasic, "invalid_client"
	}
	if client.Confidential {
		if !hasFormSecret || !client.CheckSecret(secret) {
			return clients.Client{}, hasBasic, "invalid_client"
		}
		return client, hasBasic, ""
	}
	if hasFormSecret {
		return clients.Client{}, hasBasic, "invalid_client"
	}
	return client, hasBasic, ""
}

func (h *Handler) issueTokens(r *http.Request, rec store.AuthorizationCode, clientID string, now time.Time) (accessToken, idToken, jti string, expiresIn int64, err error) {
	jti, err = h.randomJTI()
	if err != nil {
		return "", "", "", 0, err
	}
	lifetime := h.accessTokenLifetime
	if lifetime <= 0 {
		lifetime = defaultAccessTokenLifetime
	}
	expiresIn = int64(lifetime / time.Second)
	exp := now.Add(lifetime)
	accessClaims := map[string]any{
		"iss":       h.issuer,
		"sub":       rec.Subject,
		"aud":       h.audience,
		"exp":       exp.Unix(),
		"iat":       now.Unix(),
		"jti":       jti,
		"client_id": clientID,
		"scope":     rec.Scope,
	}
	accessToken, alg, err := h.signJWT(r.Context(), accessTokenTyp, accessClaims)
	if err != nil {
		return "", "", "", 0, err
	}
	if !scopeContains(rec.Scope, "openid") {
		return accessToken, "", jti, expiresIn, nil
	}
	authTime := rec.AuthTime
	if authTime.IsZero() {
		authTime = rec.IssuedAt
	}
	idClaims := map[string]any{
		"iss":       h.issuer,
		"sub":       rec.Subject,
		"aud":       clientID,
		"exp":       exp.Unix(),
		"iat":       now.Unix(),
		"auth_time": authTime.Unix(),
		"nonce":     rec.Nonce,
		"at_hash":   accessTokenHash(alg, accessToken),
	}
	idToken, _, err = h.signJWT(r.Context(), idTokenTyp, idClaims)
	if err != nil {
		return "", "", "", 0, err
	}
	return accessToken, idToken, jti, expiresIn, nil
}

func (h *Handler) revokeIssuedTokens(r *http.Request, codeHash string, now time.Time) {
	if h.tokens == nil || codeHash == "" {
		return
	}
	_ = h.tokens.RevokeAccessTokensForCode(r.Context(), codeHash, now)
}

func (h *Handler) randomJTI() (string, error) {
	buf := make([]byte, 16)
	read := h.randRead
	if read == nil {
		read = rand.Read
	}
	if _, err := io.ReadFull(readerFunc(read), buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

func pkceMatches(verifier, challenge string) bool {
	sum := sha256.Sum256([]byte(verifier))
	computed := base64.RawURLEncoding.EncodeToString(sum[:])
	if len(computed) != len(challenge) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(computed), []byte(challenge)) == 1
}

func validCodeVerifier(verifier string) bool {
	if len(verifier) < pkceVerifierMin || len(verifier) > pkceVerifierMax {
		return false
	}
	for i := 0; i < len(verifier); i++ {
		if !pkceUnreserved(verifier[i]) {
			return false
		}
	}
	return utf8.ValidString(verifier)
}

func pkceUnreserved(c byte) bool {
	return c >= 'A' && c <= 'Z' ||
		c >= 'a' && c <= 'z' ||
		c >= '0' && c <= '9' ||
		c == '-' || c == '.' || c == '_' || c == '~'
}

func duplicatedTokenParam(form map[string][]string) bool {
	for _, key := range []string{
		"grant_type", "code", "redirect_uri", "client_id", "client_secret", "code_verifier",
	} {
		if len(form[key]) > 1 {
			return true
		}
	}
	return false
}

func formValue(form map[string][]string, key string) (string, bool) {
	values, ok := form[key]
	if !ok || len(values) == 0 {
		return "", false
	}
	return values[0], true
}

func scopeContains(scope, want string) bool {
	return containsScope(splitScope(scope), want)
}

func setTokenHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
}

func writeTokenError(w http.ResponseWriter, status int, code string, basic bool) {
	setTokenHeaders(w)
	if status == http.StatusUnauthorized && basic {
		w.Header().Set("WWW-Authenticate", `Basic realm="poorter"`)
	}
	writeTokenJSON(w, status, tokenErrorBody{Error: code})
}

func writeTokenJSON(w http.ResponseWriter, status int, body any) {
	setTokenHeaders(w)
	w.Header().Set("Content-Type", tokenJSONType)
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	_ = enc.Encode(body)
}
