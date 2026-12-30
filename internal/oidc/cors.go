package oidc

import (
	"net/http"
	"strings"

	"github.com/izmno/poorter/internal/clients"
)

const corsAllowOrigin = "Access-Control-Allow-Origin"

// NormalizeCORSOrigin checks that value is a browser origin and returns
// the canonical scheme://host[:port] form. HTTPS is accepted. HTTP is
// accepted only for loopback hosts. Wildcards, paths, query strings,
// fragments and userinfo are refused.
func NormalizeCORSOrigin(value string) (string, bool) {
	value = strings.TrimSpace(value)
	if value == "" || value == "*" {
		return "", false
	}
	u, ok := clients.ParseAbsoluteURL(value)
	if !ok {
		return "", false
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.User != nil {
		return "", false
	}
	if u.Path != "" && u.Path != "/" {
		return "", false
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !clients.IsLoopbackHost(u.Hostname()) {
			return "", false
		}
	default:
		return "", false
	}
	if u.Host == "" {
		return "", false
	}
	return u.Scheme + "://" + u.Host, true
}

func normalizeCORSOrigins(origins []string) []string {
	if len(origins) == 0 {
		return nil
	}
	out := make([]string, 0, len(origins))
	seen := make(map[string]struct{}, len(origins))
	for _, origin := range origins {
		normalized, ok := NormalizeCORSOrigin(origin)
		if !ok {
			continue
		}
		if _, dup := seen[normalized]; dup {
			continue
		}
		seen[normalized] = struct{}{}
		out = append(out, normalized)
	}
	return out
}

func (h *Handler) writeCORS(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return
	}
	for _, allowed := range h.corsOrigins {
		if origin == allowed {
			w.Header().Set(corsAllowOrigin, allowed)
			w.Header().Add("Vary", "Origin")
			return
		}
	}
}
