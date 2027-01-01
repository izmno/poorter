package oauth

import (
	"context"
	"errors"
	"net/http"
	"strconv"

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

	rec, err := h.refresh.GetRefreshToken(r.Context(), HashRefreshToken(token))
	if err != nil {
		if errors.Is(err, store.ErrRefreshTokenNotFound) {
			writeRevokeOK(w)
			return
		}
		writeTokenError(w, http.StatusInternalServerError, "server_error", false)
		return
	}
	if rec.ClientID != client.ID {
		writeRevokeOK(w)
		return
	}

	persistCtx := context.WithoutCancel(r.Context())
	if err := h.refresh.RevokeRefreshGrant(persistCtx, rec.GrantID, h.now()); err != nil {
		h.log("refresh grant revocation failed")
		writeTokenError(w, http.StatusInternalServerError, "server_error", false)
		return
	}
	writeRevokeOK(w)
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
