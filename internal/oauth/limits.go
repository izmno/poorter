package oauth

import (
	"net/http"

	"github.com/izmno/poorter/internal/limit"
)

func positiveOr(value, fallback int) int {
	if value <= 0 {
		return fallback
	}
	return value
}

func positive64Or(value, fallback int64) int64 {
	if value <= 0 {
		return fallback
	}
	return value
}

func (h *Handler) allowAuthorize(w http.ResponseWriter, r *http.Request) bool {
	result, retry := h.authorizeGate.Check(w, r)
	switch result {
	case limit.TooManyRequests:
		w.Header().Set("Retry-After", limit.RetryAfter(retry))
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return false
	case limit.BodyTooLarge:
		http.Error(w, "request entity too large", http.StatusRequestEntityTooLarge)
		return false
	case limit.BodyUnreadable:
		writeErrorPage(w)
		return false
	default:
		return true
	}
}

func (h *Handler) allowToken(w http.ResponseWriter, r *http.Request) bool {
	return h.allowTokenLike(w, r, &h.tokenGate)
}

func (h *Handler) allowRevoke(w http.ResponseWriter, r *http.Request) bool {
	return h.allowTokenLike(w, r, &h.revokeGate)
}

func (h *Handler) allowTokenLike(w http.ResponseWriter, r *http.Request, gate *limit.Gate) bool {
	result, retry := gate.Check(w, r)
	switch result {
	case limit.TooManyRequests:
		w.Header().Set("Retry-After", limit.RetryAfter(retry))
		writeTokenError(w, http.StatusTooManyRequests, "temporarily_unavailable", false)
		return false
	case limit.BodyTooLarge:
		writeTokenError(w, http.StatusRequestEntityTooLarge, "invalid_request", false)
		return false
	case limit.BodyUnreadable:
		writeTokenError(w, http.StatusBadRequest, "invalid_request", false)
		return false
	default:
		return true
	}
}
