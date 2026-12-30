// Package oidc serves the OpenID Connect discovery document, the OAuth
// authorization server metadata document, and the public JWKS. Published
// URLs come from the configured issuer, never from request host headers.
// JWKS responses contain public key parameters only. CORS is applied to
// metadata and JWKS only for configured origins.
package oidc

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/izmno/poorter/internal/store"
)

const (
	discoveryPath = "/.well-known/openid-configuration"
	metadataPath  = "/.well-known/oauth-authorization-server"
	jwksPath      = "/jwks"

	// DefaultOverlap is how long a retired signing key stays published.
	// It matches the longest lifetime of a token that key signed.
	DefaultOverlap = 10 * time.Minute

	jsonContentType = "application/json"
	cacheControl    = "public, max-age=60"
)

// KeyStore loads public signing-key records. Implementations must not
// return private key material.
type KeyStore interface {
	ListPublishedKeyRecords(ctx context.Context) ([]store.PublishedKeyRecord, error)
}

// Options configures the discovery, metadata and JWKS handler.
type Options struct {
	Issuer      string
	Keys        KeyStore
	Overlap     time.Duration
	Now         func() time.Time
	CORSOrigins []string
}

// Handler serves discovery, OAuth metadata and JWKS.
type Handler struct {
	issuer      string
	jwksURI     string
	keys        KeyStore
	overlap     time.Duration
	now         func() time.Time
	corsOrigins []string
	mux         *http.ServeMux

	mu         sync.RWMutex
	registered map[Endpoint]bool
}

// New returns a handler for the configured issuer.
func New(opts Options) *Handler {
	issuer := strings.TrimSpace(opts.Issuer)
	overlap := opts.Overlap
	if overlap <= 0 {
		overlap = DefaultOverlap
	}
	now := opts.Now
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	h := &Handler{
		issuer:      issuer,
		jwksURI:     jwksURI(issuer),
		keys:        opts.Keys,
		overlap:     overlap,
		now:         now,
		corsOrigins: normalizeCORSOrigins(opts.CORSOrigins),
		mux:         http.NewServeMux(),
		registered:  map[Endpoint]bool{},
	}
	h.mux.HandleFunc(discoveryPath, h.serveDiscovery)
	h.mux.HandleFunc(metadataPath, h.serveMetadata)
	h.mux.HandleFunc(jwksPath, h.serveJWKS)
	if prefix := issuerPath(issuer); prefix != "" {
		h.mux.HandleFunc(prefix+discoveryPath, h.serveDiscovery)
		h.mux.HandleFunc(prefix+metadataPath, h.serveMetadata)
		h.mux.HandleFunc(prefix+jwksPath, h.serveJWKS)
		h.mux.HandleFunc(metadataPath+prefix, h.serveMetadata)
	}
	return h
}

// Register records that an endpoint is mounted. Discovery and OAuth
// metadata then publish that endpoint. The authorization endpoint also
// publishes response types. The token endpoint also publishes grant
// types and token authentication methods.
func (h *Handler) Register(ep Endpoint) {
	if h == nil || !knownEndpoint(ep) {
		return
	}
	h.mu.Lock()
	h.registered[ep] = true
	h.mu.Unlock()
}

func (h *Handler) registeredEndpoints() map[Endpoint]bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make(map[Endpoint]bool, len(h.registered))
	for ep, ok := range h.registered {
		out[ep] = ok
	}
	return out
}

// ServeHTTP writes discovery, metadata, JWKS, or an error status.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.isCORSPath(r.URL.Path) {
		h.writeCORS(w, r)
	}
	if h.isDocumentPath(r.URL.Path) && r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	h.mux.ServeHTTP(w, r)
}

func (h *Handler) isDocumentPath(path string) bool {
	if path == discoveryPath || path == metadataPath || path == jwksPath {
		return true
	}
	prefix := issuerPath(h.issuer)
	if prefix == "" {
		return false
	}
	return path == prefix+discoveryPath || path == prefix+metadataPath || path == prefix+jwksPath || path == metadataPath+prefix
}

func (h *Handler) isCORSPath(path string) bool {
	if path == metadataPath || path == jwksPath {
		return true
	}
	prefix := issuerPath(h.issuer)
	if prefix == "" {
		return false
	}
	return path == prefix+metadataPath || path == prefix+jwksPath || path == metadataPath+prefix
}

func (h *Handler) serveDiscovery(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, metadataDocument(h.issuer, h.jwksURI, h.registeredEndpoints()))
}

func (h *Handler) serveMetadata(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, metadataDocument(h.issuer, h.jwksURI, h.registeredEndpoints()))
}

func (h *Handler) serveJWKS(w http.ResponseWriter, r *http.Request) {
	if h.keys == nil {
		http.Error(w, "signing keys unavailable", http.StatusInternalServerError)
		return
	}
	records, err := h.keys.ListPublishedKeyRecords(r.Context())
	if err != nil {
		http.Error(w, "signing keys unavailable", http.StatusInternalServerError)
		return
	}
	keys, err := publishedJWKs(records, h.now(), h.overlap)
	if err != nil {
		http.Error(w, "signing keys unavailable", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, jwksDocument{Keys: keys})
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", jsonContentType)
	w.Header().Set("Cache-Control", cacheControl)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	_ = enc.Encode(body)
}

func jwksURI(issuer string) string {
	return strings.TrimRight(issuer, "/") + jwksPath
}

func issuerPath(issuer string) string {
	u, err := url.Parse(issuer)
	if err != nil {
		return ""
	}
	path := strings.TrimSuffix(u.EscapedPath(), "/")
	if path == "" || path == "/" {
		return ""
	}
	return path
}
