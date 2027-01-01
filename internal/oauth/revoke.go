package oauth

import (
	"context"
	"errors"
	"net/http"
	"strconv"

	"github.com/izmno/poorter/internal/oidc"
	"github.com/izmno/poorter/internal/store"
)

func (h *Handler) serveRevoke(w http.ResponseWriter, r *http.Request) {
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
	if duplicatedRevokeParam(r.PostForm) {
		writeTokenError(w, http.StatusBadRequest, "invalid_request", false)
		return
	}

	client, usedBasic, authErr := h.authenticateTokenClient(r)
	if authErr != "" {
		writeTokenError(w, http.StatusUnauthorized, "invalid_client", usedBasic)
		return
	}

	token, hasToken := formValue(r.PostForm, "token")
	if !hasToken || token == "" {
		writeTokenError(w, http.StatusBadRequest, "invalid_request", false)
		return
	}

	if h.refresh == nil {
		writeTokenError(w, http.StatusInternalServerError, "server_error", false)
		return
	}

	grantID, ownerID, found, lookupErr := h.lookupRevocationTarget(r, token)
	if lookupErr != nil {
		writeTokenError(w, http.StatusInternalServerError, "server_error", false)
		return
	}
	if !found || ownerID != client.ID {
		writeRevokeOK(w)
		return
	}

	persistCtx := context.WithoutCancel(r.Context())
	if err := h.refresh.RevokeRefreshGrant(persistCtx, grantID, h.now()); err != nil {
		h.log("refresh grant revocation failed")
		writeTokenError(w, http.StatusInternalServerError, "server_error", false)
		return
	}
	writeRevokeOK(w)
}

func (h *Handler) lookupRevocationTarget(r *http.Request, token string) (grantID, ownerID string, found bool, err error) {
	rec, refreshErr := h.refresh.GetRefreshToken(r.Context(), HashRefreshToken(token))
	if refreshErr == nil {
		return rec.GrantID, rec.ClientID, true, nil
	}
	if !errors.Is(refreshErr, store.ErrRefreshTokenNotFound) {
		return "", "", false, refreshErr
	}
	return h.lookupAccessTokenGrant(r, token)
}

// lookupAccessTokenGrant verifies the presented access token before trusting
// its jti. Expiry is skipped so a client can still revoke an expired access
// token and its grant. A token that fails verification is treated as unknown.
func (h *Handler) lookupAccessTokenGrant(r *http.Request, token string) (grantID, ownerID string, found bool, err error) {
	if h.tokens == nil {
		return "", "", false, nil
	}
	verified, verifyErr := oidc.VerifyAccessToken(r.Context(), oidc.AccessTokenVerification{
		Issuer:           h.issuer,
		Audience:         h.audience,
		AllowedAudiences: h.allowedResources,
		Keys:             h.keys,
		Now:              h.now(),
		Overlap:          oidc.DefaultOverlap,
		CheckExpiry:      false,
	}, token)
	if verifyErr != nil {
		if errors.Is(verifyErr, oidc.ErrAccessTokenKeysUnavailable) {
			return "", "", false, verifyErr
		}
		return "", "", false, nil
	}
	access, getErr := h.tokens.GetAccessToken(r.Context(), verified.JTI)
	if getErr != nil {
		if errors.Is(getErr, store.ErrAccessTokenNotFound) {
			return "", "", false, nil
		}
		return "", "", false, getErr
	}
	owner, ownerErr := h.grantClientID(r, access.CodeHash)
	if ownerErr != nil {
		return "", "", false, ownerErr
	}
	if owner == "" {
		return "", "", false, nil
	}
	if verified.ClientID != "" && verified.ClientID != owner {
		return "", "", false, nil
	}
	return access.CodeHash, owner, true, nil
}

func (h *Handler) grantClientID(r *http.Request, grantID string) (string, error) {
	if grantID == "" || h.codes == nil {
		return "", nil
	}
	rec, err := h.codes.GetAuthorizationCode(r.Context(), grantID)
	if err != nil {
		if errors.Is(err, store.ErrAuthorizationCodeNotFound) {
			return "", nil
		}
		return "", err
	}
	return rec.ClientID, nil
}

func duplicatedRevokeParam(form map[string][]string) bool {
	for _, key := range []string{"token", "token_type_hint", "client_id", "client_secret"} {
		if len(form[key]) > 1 {
			return true
		}
	}
	return false
}

func writeRevokeOK(w http.ResponseWriter) {
	setTokenHeaders(w)
	w.WriteHeader(http.StatusOK)
}
