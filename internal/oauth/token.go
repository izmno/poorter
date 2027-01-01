package oauth

import (
	"context"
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
	"strconv"
	"strings"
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
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token,omitempty"`
	IDToken      string `json:"id_token,omitempty"`
	Scope        string `json:"scope"`
}

type tokenSubject struct {
	Subject  string
	Scope    string
	Nonce    string
	AuthTime time.Time
	IssuedAt time.Time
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
	if ok, retry := h.limiter.allow(clientIP(r.RemoteAddr), h.now()); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds())))
		writeTokenError(w, http.StatusTooManyRequests, "temporarily_unavailable", false)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxTokenBodyBytes)
	if err := r.ParseForm(); err != nil {
		writeTokenError(w, http.StatusBadRequest, "invalid_request", false)
		return
	}
	grantType, hasGrant := formValue(r.PostForm, "grant_type")
	if duplicatedTokenParam(r.PostForm, grantType) {
		writeTokenError(w, http.StatusBadRequest, "invalid_request", false)
		return
	}
	if !hasGrant || grantType == "" {
		writeTokenError(w, http.StatusBadRequest, "invalid_request", false)
		return
	}
	if grantType == "refresh_token" {
		h.serveRefresh(w, r)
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
	if !client.AllowsGrant("authorization_code") {
		writeTokenError(w, http.StatusBadRequest, "unauthorized_client", usedBasic)
		return
	}

	code, hasCode := formValue(r.PostForm, "code")
	redirectURI, hasRedirect := formValue(r.PostForm, "redirect_uri")
	verifier, hasVerifier := formValue(r.PostForm, "code_verifier")
	if !hasCode || code == "" {
		writeTokenError(w, http.StatusBadRequest, "invalid_request", false)
		return
	}
	if !hasVerifier || verifier == "" || !validCodeVerifier(verifier) {
		writeTokenError(w, http.StatusBadRequest, "invalid_grant", false)
		return
	}

	if h.codes == nil {
		writeTokenError(w, http.StatusInternalServerError, "server_error", false)
		return
	}
	now := h.now()
	codeHash := HashCode(code)
	rec, err := h.codes.GetAuthorizationCode(r.Context(), codeHash)
	if err != nil {
		if errors.Is(err, store.ErrAuthorizationCodeNotFound) {
			writeTokenError(w, http.StatusBadRequest, "invalid_grant", false)
			return
		}
		writeTokenError(w, http.StatusInternalServerError, "server_error", false)
		return
	}
	if !rec.ConsumedAt.IsZero() || !rec.RevokedAt.IsZero() {
		if _, consumeErr := Consume(r.Context(), h.codes, code, now); consumeErr != nil &&
			!errors.Is(consumeErr, store.ErrAuthorizationCodeReplay) &&
			!errors.Is(consumeErr, store.ErrAuthorizationCodeRevoked) &&
			!errors.Is(consumeErr, store.ErrAuthorizationCodeExpired) &&
			!errors.Is(consumeErr, store.ErrAuthorizationCodeNotFound) {
			writeTokenError(w, http.StatusInternalServerError, "server_error", false)
			return
		}
		h.revokeIssuedTokens(r, rec.CodeHash, now)
		writeTokenError(w, http.StatusBadRequest, "invalid_grant", false)
		return
	}
	if !rec.ExpiresAt.After(now) {
		writeTokenError(w, http.StatusBadRequest, "invalid_grant", false)
		return
	}
	if rec.ClientID != client.ID {
		writeTokenError(w, http.StatusBadRequest, "invalid_grant", false)
		return
	}
	audience, resourceOK := h.audienceForTokenRequest(rec.Resource, r.PostForm["resource"])
	if !resourceOK {
		h.log("invalid_target")
		writeTokenError(w, http.StatusBadRequest, "invalid_target", false)
		return
	}
	if rec.RedirectURIRequested && (!hasRedirect || redirectURI == "") {
		writeTokenError(w, http.StatusBadRequest, "invalid_request", false)
		return
	}
	if hasRedirect && redirectURI != "" && rec.RedirectURI != redirectURI {
		writeTokenError(w, http.StatusBadRequest, "invalid_grant", false)
		return
	}
	if !pkceMatches(verifier, rec.CodeChallenge) {
		writeTokenError(w, http.StatusBadRequest, "invalid_grant", false)
		return
	}

	consumed, err := Consume(r.Context(), h.codes, code, now)
	if err != nil {
		if errors.Is(err, store.ErrAuthorizationCodeReplay) || errors.Is(err, store.ErrAuthorizationCodeRevoked) {
			h.revokeIssuedTokens(r, consumed.CodeHash, now)
			writeTokenError(w, http.StatusBadRequest, "invalid_grant", false)
			return
		}
		if errors.Is(err, store.ErrAuthorizationCodeNotFound) || errors.Is(err, store.ErrAuthorizationCodeExpired) {
			writeTokenError(w, http.StatusBadRequest, "invalid_grant", false)
			return
		}
		writeTokenError(w, http.StatusInternalServerError, "server_error", false)
		return
	}

	if h.beforeStoreToken != nil {
		h.beforeStoreToken()
	}

	if refused, err := h.subjectDisabled(r.Context(), consumed.Subject); err != nil {
		writeTokenError(w, http.StatusInternalServerError, "server_error", false)
		return
	} else if refused {
		writeTokenError(w, http.StatusBadRequest, "invalid_grant", false)
		return
	}

	accessToken, idToken, jti, expiresIn, err := h.issueTokens(r, tokenSubject{
		Subject:  consumed.Subject,
		Scope:    consumed.Scope,
		Nonce:    consumed.Nonce,
		AuthTime: consumed.AuthTime,
		IssuedAt: consumed.IssuedAt,
	}, client.ID, audience, now)
	if err != nil {
		writeTokenError(w, http.StatusInternalServerError, "server_error", false)
		return
	}
	if h.tokens != nil {
		if err := h.tokens.InsertAccessToken(r.Context(), store.AccessToken{
			JTI:       jti,
			CodeHash:  consumed.CodeHash,
			ExpiresAt: now.Add(h.accessTokenLifetime),
		}); err != nil {
			writeTokenError(w, http.StatusInternalServerError, "server_error", false)
			return
		}
		stored, getErr := h.codes.GetAuthorizationCode(r.Context(), consumed.CodeHash)
		if getErr != nil {
			h.log("token grant lookup after issue failed")
			writeTokenError(w, http.StatusInternalServerError, "server_error", false)
			return
		}
		if !stored.RevokedAt.IsZero() {
			h.rejectIssuedGrant(r, consumed.CodeHash, now)
			writeTokenError(w, http.StatusBadRequest, "invalid_grant", false)
			return
		}
	}

	body := tokenSuccessBody{
		AccessToken: accessToken,
		TokenType:   "Bearer",
		ExpiresIn:   expiresIn,
		Scope:       consumed.Scope,
	}
	if idToken != "" {
		body.IDToken = idToken
	}
	if scopeContains(consumed.Scope, "offline_access") && client.AllowsGrant("refresh_token") {
		refreshToken, refreshErr := h.issueRefreshToken(r, consumed, now)
		if refreshErr != nil {
			writeTokenError(w, http.StatusInternalServerError, "server_error", false)
			return
		}
		body.RefreshToken = refreshToken
		stored, getErr := h.codes.GetAuthorizationCode(r.Context(), consumed.CodeHash)
		if getErr != nil {
			h.log("token grant lookup after refresh issue failed")
			writeTokenError(w, http.StatusInternalServerError, "server_error", false)
			return
		}
		if !stored.RevokedAt.IsZero() {
			h.rejectIssuedGrant(r, consumed.CodeHash, now)
			writeTokenError(w, http.StatusBadRequest, "invalid_grant", false)
			return
		}
	}
	if refused, err := h.issuedGrantRefused(r, consumed.Subject, consumed.CodeHash, now); err != nil {
		writeTokenError(w, http.StatusInternalServerError, "server_error", false)
		return
	} else if refused {
		h.rejectIssuedGrant(r, consumed.CodeHash, now)
		writeTokenError(w, http.StatusBadRequest, "invalid_grant", false)
		return
	}
	h.markClientUsed(r.Context(), client)
	writeTokenJSON(w, http.StatusOK, body)
}

func (h *Handler) markClientUsed(ctx context.Context, client clients.Client) {
	if !client.Registered || h.clients == nil {
		return
	}
	marker, ok := h.clients.(clientUseMarker)
	if !ok {
		return
	}
	marker.MarkUsed(ctx, client.ID)
}

func (h *Handler) issuedGrantRefused(r *http.Request, subject, codeHash string, now time.Time) (bool, error) {
	if refused, err := h.subjectDisabled(r.Context(), subject); err != nil {
		return false, err
	} else if refused {
		return true, nil
	}
	if h.issueGuard == nil {
		return false, nil
	}
	if err := h.issueGuard.ConfirmTokenIssue(r.Context(), subject, codeHash, now); err != nil {
		if errors.Is(err, store.ErrUserDisabled) {
			return true, nil
		}
		return false, err
	}
	return false, nil
}

func (h *Handler) rejectIssuedGrant(r *http.Request, codeHash string, now time.Time) {
	h.revokeIssuedTokens(r, codeHash, now)
	if h.refresh == nil || codeHash == "" {
		return
	}
	ctx := context.WithoutCancel(r.Context())
	if err := h.refresh.RevokeRefreshGrant(ctx, codeHash, now); err != nil {
		h.log("issued grant revocation failed")
	}
}

func (h *Handler) subjectDisabled(ctx context.Context, subject string) (bool, error) {
	if h.users == nil || strings.TrimSpace(subject) == "" {
		return false, nil
	}
	active, found, err := h.users.UserActive(ctx, subject)
	if err != nil {
		return false, err
	}
	return found && !active, nil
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

func (h *Handler) issueTokens(r *http.Request, rec tokenSubject, clientID, audience string, now time.Time) (accessToken, idToken, jti string, expiresIn int64, err error) {
	jti, err = h.randomJTI()
	if err != nil {
		return "", "", "", 0, err
	}
	lifetime := h.accessTokenLifetime
	if lifetime <= 0 {
		lifetime = defaultAccessTokenLifetime
	}
	if audience == "" {
		audience = h.audience
	}
	expiresIn = int64(lifetime / time.Second)
	exp := now.Add(lifetime)
	snap, err := h.snapshotKey(r.Context())
	if err != nil {
		return "", "", "", 0, err
	}
	accessClaims := map[string]any{
		"iss":       h.issuer,
		"sub":       rec.Subject,
		"aud":       audience,
		"exp":       exp.Unix(),
		"iat":       now.Unix(),
		"jti":       jti,
		"client_id": clientID,
		"scope":     rec.Scope,
	}
	accessToken, err = h.signJWT(r.Context(), snap, accessTokenTyp, accessClaims)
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
		"at_hash":   accessTokenHash(snap.alg, accessToken),
	}
	idToken, err = h.signJWT(r.Context(), snap, idTokenTyp, idClaims)
	if err != nil {
		return "", "", "", 0, err
	}
	return accessToken, idToken, jti, expiresIn, nil
}

func (h *Handler) revokeIssuedTokens(r *http.Request, codeHash string, now time.Time) {
	if codeHash == "" {
		return
	}
	ctx := context.WithoutCancel(r.Context())
	if h.tokens != nil {
		if err := h.tokens.RevokeAccessTokensForCode(ctx, codeHash, now); err != nil {
			h.log("token replay revocation failed")
		}
	}
	if h.refresh != nil {
		h.revokeRefreshGrant(ctx, codeHash, now)
	}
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

func duplicatedTokenParam(form map[string][]string, grantType string) bool {
	keys := []string{"grant_type", "code", "redirect_uri", "client_id", "client_secret", "code_verifier"}
	if grantType == "refresh_token" {
		keys = append(keys, "refresh_token", "scope")
	}
	for _, key := range keys {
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
