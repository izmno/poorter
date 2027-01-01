package oauth

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/izmno/poorter/internal/store"
)

func (h *Handler) serveRefresh(w http.ResponseWriter, r *http.Request) {
	refreshToken, hasRefresh := formValue(r.PostForm, "refresh_token")
	if !hasRefresh || refreshToken == "" {
		writeTokenError(w, http.StatusBadRequest, "invalid_request", false)
		return
	}
	if h.refresh == nil {
		writeTokenError(w, http.StatusInternalServerError, "server_error", false)
		return
	}

	now := h.now()
	tokenHash := HashRefreshToken(refreshToken)
	rec, err := h.refresh.GetRefreshToken(r.Context(), tokenHash)
	if err != nil {
		if errors.Is(err, store.ErrRefreshTokenNotFound) {
			writeTokenError(w, http.StatusBadRequest, "invalid_grant", false)
			return
		}
		writeTokenError(w, http.StatusInternalServerError, "server_error", false)
		return
	}

	persistCtx := context.WithoutCancel(r.Context())
	if !rec.ConsumedAt.IsZero() {
		h.revokeRefreshGrant(persistCtx, rec.GrantID, now)
		h.noteRefreshReuse()
		writeTokenError(w, http.StatusBadRequest, "invalid_grant", false)
		return
	}
	if !rec.RevokedAt.IsZero() || h.refreshTokenExpired(rec, now) {
		writeTokenError(w, http.StatusBadRequest, "invalid_grant", false)
		return
	}

	client, usedBasic, authErr := h.authenticateTokenClient(r)
	if authErr != "" {
		writeTokenError(w, http.StatusUnauthorized, "invalid_client", usedBasic)
		return
	}
	if rec.ClientID != client.ID {
		writeTokenError(w, http.StatusBadRequest, "invalid_grant", false)
		return
	}
	if !client.AllowsGrant("refresh_token") {
		writeTokenError(w, http.StatusBadRequest, "unauthorized_client", usedBasic)
		return
	}
	if refused, err := h.subjectDisabled(r.Context(), rec.Subject); err != nil {
		writeTokenError(w, http.StatusInternalServerError, "server_error", false)
		return
	} else if refused {
		writeTokenError(w, http.StatusBadRequest, "invalid_grant", false)
		return
	}
	audience, resourceOK := h.audienceForTokenRequest(rec.Resource, r.PostForm["resource"])
	if !resourceOK {
		h.log("invalid_target")
		writeTokenError(w, http.StatusBadRequest, "invalid_target", false)
		return
	}

	scope := rec.Scope
	if requested, hasScope := formValue(r.PostForm, "scope"); hasScope && strings.TrimSpace(requested) != "" {
		if !scopeSubset(requested, rec.Scope) {
			writeTokenError(w, http.StatusBadRequest, "invalid_scope", false)
			return
		}
		scope = strings.Join(splitScope(requested), " ")
	}

	nextPlain, err := h.randomRefreshToken()
	if err != nil {
		writeTokenError(w, http.StatusInternalServerError, "server_error", false)
		return
	}
	previous, err := h.refresh.RotateRefreshToken(persistCtx, tokenHash, client.ID, store.RefreshToken{
		TokenHash: HashRefreshToken(nextPlain),
		Scope:     scope,
	}, now, h.refreshIdleLifetime, h.refreshAbsoluteLifetime)
	if err != nil {
		if errors.Is(err, store.ErrRefreshTokenReuse) {
			h.noteRefreshReuse()
			writeTokenError(w, http.StatusBadRequest, "invalid_grant", false)
			return
		}
		if errors.Is(err, store.ErrRefreshTokenNotFound) ||
			errors.Is(err, store.ErrRefreshTokenRevoked) ||
			errors.Is(err, store.ErrRefreshTokenExpired) ||
			errors.Is(err, store.ErrRefreshTokenClientMismatch) {
			writeTokenError(w, http.StatusBadRequest, "invalid_grant", false)
			return
		}
		h.log("refresh rotation failed")
		writeTokenError(w, http.StatusInternalServerError, "server_error", false)
		return
	}

	if h.beforeStoreRefreshAccess != nil {
		h.beforeStoreRefreshAccess()
	}

	accessToken, idToken, jti, expiresIn, err := h.issueTokens(r, tokenSubject{
		Subject:  previous.Subject,
		Scope:    scope,
		Nonce:    previous.Nonce,
		AuthTime: previous.AuthTime,
		IssuedAt: previous.GrantCreatedAt,
	}, client.ID, audience, now)
	if err != nil {
		writeTokenError(w, http.StatusInternalServerError, "server_error", false)
		return
	}
	if h.tokens != nil {
		if err := h.tokens.InsertAccessToken(r.Context(), store.AccessToken{
			JTI:       jti,
			CodeHash:  previous.GrantID,
			ExpiresAt: now.Add(h.accessTokenLifetime),
		}); err != nil {
			writeTokenError(w, http.StatusInternalServerError, "server_error", false)
			return
		}
	}
	revoked, revokedErr := h.refresh.RefreshGrantRevoked(persistCtx, previous.GrantID)
	if revokedErr != nil {
		h.log("refresh grant lookup after issue failed")
		writeTokenError(w, http.StatusInternalServerError, "server_error", false)
		return
	}
	if revoked {
		h.revokeRefreshGrant(persistCtx, previous.GrantID, now)
		writeTokenError(w, http.StatusBadRequest, "invalid_grant", false)
		return
	}

	body := tokenSuccessBody{
		AccessToken:  accessToken,
		TokenType:    "Bearer",
		ExpiresIn:    expiresIn,
		RefreshToken: nextPlain,
		Scope:        scope,
	}
	if idToken != "" {
		body.IDToken = idToken
	}
	h.markClientUsed(r.Context(), client)
	writeTokenJSON(w, http.StatusOK, body)
}

func (h *Handler) issueRefreshToken(r *http.Request, rec store.AuthorizationCode, now time.Time) (string, error) {
	if h.refresh == nil {
		return "", errStoreUnavailable
	}
	for attempt := 0; attempt < 5; attempt++ {
		plain, err := h.randomRefreshToken()
		if err != nil {
			return "", err
		}
		err = h.refresh.InsertRefreshToken(r.Context(), store.RefreshToken{
			TokenHash:      HashRefreshToken(plain),
			GrantID:        rec.CodeHash,
			ClientID:       rec.ClientID,
			Subject:        rec.Subject,
			Scope:          rec.Scope,
			Resource:       rec.Resource,
			Nonce:          rec.Nonce,
			AuthTime:       rec.AuthTime,
			GrantCreatedAt: now,
			IssuedAt:       now,
		})
		if err != nil {
			if uniqueConflict(err) {
				continue
			}
			return "", err
		}
		return plain, nil
	}
	return "", errRefreshCollision
}

func (h *Handler) randomRefreshToken() (string, error) {
	return h.randomCode()
}

func (h *Handler) refreshTokenExpired(rec store.RefreshToken, now time.Time) bool {
	idle := h.refreshIdleLifetime
	if idle <= 0 {
		idle = defaultRefreshIdleLifetime
	}
	absolute := h.refreshAbsoluteLifetime
	if absolute <= 0 {
		absolute = defaultRefreshAbsoluteLifetime
	}
	if !now.Before(rec.IssuedAt.Add(idle)) {
		return true
	}
	if !now.Before(rec.GrantCreatedAt.Add(absolute)) {
		return true
	}
	return false
}

func (h *Handler) revokeRefreshGrant(ctx context.Context, grantID string, now time.Time) {
	if h.refresh == nil || grantID == "" {
		return
	}
	if err := h.refresh.RevokeRefreshGrant(ctx, grantID, now); err != nil {
		h.log("refresh grant revocation failed")
	}
}

func (h *Handler) noteRefreshReuse() {
	h.log("refresh token reuse detected")
	if h.onRefreshReuse != nil {
		h.onRefreshReuse()
	}
}

// HashRefreshToken returns the stored hash of a refresh token.
func HashRefreshToken(token string) string {
	return HashCode(token)
}

func scopeSubset(requested, granted string) bool {
	allowed := map[string]struct{}{}
	for _, scope := range splitScope(granted) {
		allowed[scope] = struct{}{}
	}
	requestedScopes := splitScope(requested)
	if len(requestedScopes) == 0 {
		return false
	}
	for _, scope := range requestedScopes {
		if _, ok := allowed[scope]; !ok {
			return false
		}
	}
	return true
}

const errRefreshCollision constError = "cannot issue refresh token"
