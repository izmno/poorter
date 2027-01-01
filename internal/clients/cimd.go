package clients

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/izmno/poorter/internal/fetch"
)

// Fetcher retrieves one metadata document. Production uses the SSRF-safe fetcher.
type Fetcher interface {
	Fetch(ctx context.Context, rawURL string) (fetch.Result, error)
}

// Clock supplies the current time. Tests inject a frozen clock.
type Clock interface {
	Now() time.Time
}

type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now() }

// ResolveError is a client resolution failure. Messages never include a
// document body or a secret.
type ResolveError struct {
	msg           string
	invalidClient bool
}

func (e *ResolveError) Error() string {
	return e.msg
}

func (e *ResolveError) InvalidClient() bool {
	return e != nil && e.invalidClient
}

func resolveErrorf(invalidClient bool, format string, args ...any) *ResolveError {
	return &ResolveError{msg: sprintf(format, args...), invalidClient: invalidClient}
}

func sprintf(format string, args ...any) string {
	return clientErrorf(format, args...).Error()
}

// Resolver looks up static clients, CIMD clients and registered clients.
type Resolver struct {
	static     *Registry
	policy     Policy
	fetch      Fetcher
	cache      *documentCache
	clock      Clock
	registered RegisteredStore
	dcr        DCRPolicy
}

// ResolverOptions configures CIMD and DCR resolution.
type ResolverOptions struct {
	Static     *Registry
	Policy     Policy
	Fetcher    Fetcher
	Clock      Clock
	Cache      int
	Registered RegisteredStore
	DCR        DCRPolicy
}

// NewResolver validates policy and returns a client resolver.
func NewResolver(opts ResolverOptions) (*Resolver, error) {
	policy := NormalizePolicy(opts.Policy)
	if err := ValidatePolicy(policy); err != nil {
		return nil, err
	}
	fetcher := opts.Fetcher
	if fetcher == nil {
		fetcher = fetch.New()
	}
	clock := opts.Clock
	if clock == nil {
		clock = systemClock{}
	}
	return &Resolver{
		static:     opts.Static,
		policy:     policy,
		fetch:      fetcher,
		cache:      newDocumentCache(opts.Cache),
		clock:      clock,
		registered: opts.Registered,
		dcr:        NormalizeDCRPolicy(opts.DCR),
	}, nil
}

// Resolve returns the client for clientID. A client_id that starts with
// https:// is resolved as a CIMD URL after the policy check.
func (r *Resolver) Resolve(ctx context.Context, clientID string) (Client, error) {
	if r == nil {
		return Client{}, resolveErrorf(true, "invalid_client")
	}
	if !IsCIMDClientID(clientID) {
		if r.static != nil {
			if c, ok := r.static.Lookup(clientID); ok {
				return c, nil
			}
		}
		return r.resolveRegistered(ctx, clientID)
	}
	return r.resolveCIMD(ctx, clientID)
}

func (r *Resolver) resolveCIMD(ctx context.Context, clientID string) (Client, error) {
	if err := validateCIMDURL(clientID); err != nil {
		return Client{}, resolveErrorf(true, "invalid_client")
	}
	if !r.policy.allowsURL(clientID) {
		return Client{}, resolveErrorf(true, "invalid_client")
	}

	now := r.clock.Now()
	cached, hasCache := r.cache.get(clientID)
	if hasCache && now.Before(cached.expiresAt) {
		return cloneClient(cached.client), nil
	}

	if ctx == nil {
		ctx = context.Background()
	}
	result, err := r.fetch.Fetch(ctx, clientID)
	if err != nil {
		if hasCache && transientFailure(err) && !staleTooLong(cached, now) {
			return cloneClient(cached.client), nil
		}
		return Client{}, resolveErrorf(true, "invalid_client")
	}

	client, err := parseMetadataDocument(clientID, result.Body)
	if err != nil {
		return Client{}, resolveErrorf(true, "invalid_client")
	}
	if r.policy.Mode == ModeAllowlist {
		entry, ok := r.policy.allowlistEntry(clientID)
		if !ok {
			return Client{}, resolveErrorf(true, "invalid_client")
		}
		client.RedirectURIs = intersectRedirects(client.RedirectURIs, entry.RedirectURIs)
		if len(client.RedirectURIs) == 0 {
			return Client{}, resolveErrorf(true, "invalid_client")
		}
		client.PostLogoutRedirectURIs = intersectExact(client.PostLogoutRedirectURIs, entry.RedirectURIs)
	}

	lifetime := lifetimeFromHeader(result.Header)
	r.cache.put(cacheEntry{
		key:       clientID,
		client:    client,
		fetchedAt: now,
		expiresAt: now.Add(lifetime),
	})
	return cloneClient(client), nil
}

func intersectExact(document, allowed []string) []string {
	var out []string
	for _, docURI := range document {
		for _, allowURI := range allowed {
			if docURI == allowURI {
				out = append(out, docURI)
				break
			}
		}
	}
	return out
}

func intersectRedirects(document, allowed []string) []string {
	var out []string
	for _, docURI := range document {
		for _, allowURI := range allowed {
			if MatchRedirectURI(allowURI, docURI) || MatchRedirectURI(docURI, allowURI) || docURI == allowURI {
				out = append(out, docURI)
				break
			}
		}
	}
	return out
}

func lifetimeFromHeader(header http.Header) time.Duration {
	if header == nil {
		return minCacheLifetime
	}
	values := header.Values("Cache-Control")
	if len(values) == 0 {
		return minCacheLifetime
	}
	for _, raw := range values {
		for _, part := range strings.Split(raw, ",") {
			part = strings.TrimSpace(part)
			key, value, ok := strings.Cut(part, "=")
			if !ok {
				continue
			}
			if !strings.EqualFold(strings.TrimSpace(key), "max-age") {
				continue
			}
			value = strings.Trim(strings.TrimSpace(value), `"`)
			seconds, err := strconv.Atoi(value)
			if err != nil {
				return minCacheLifetime
			}
			return cacheLifetime(true, seconds)
		}
	}
	return minCacheLifetime
}

func transientFailure(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, fetch.ErrTimeout) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	if code, ok := fetch.StatusCode(err); ok && code >= 500 {
		return true
	}
	if errors.Is(err, fetch.ErrInvalidURL) || errors.Is(err, fetch.ErrSpecialUse) || errors.Is(err, fetch.ErrTooLarge) || errors.Is(err, fetch.ErrStatus) {
		return false
	}
	return true
}

func staleTooLong(entry cacheEntry, now time.Time) bool {
	if now.Before(entry.expiresAt) || now.Equal(entry.expiresAt) {
		return false
	}
	return now.Sub(entry.expiresAt) > maxStaleLifetime
}

// AllowsRedirectURI reports whether requested is allowed for clientID.
func (r *Resolver) AllowsRedirectURI(ctx context.Context, clientID, requested string) bool {
	client, err := r.Resolve(ctx, clientID)
	if err != nil {
		return false
	}
	return client.AllowsRedirectURI(requested)
}

// AuthorizeResult is the client-resolution outcome for an authorization request.
// A refused client or redirect URI sets ErrorPage and leaves Location empty.
type AuthorizeResult struct {
	Client      Client
	RedirectURI string
	ErrorPage   bool
	Status      int
	Location    string
}

// Authorize resolves clientID and checks redirectURI. A missing redirect URI
// is accepted only when the client has exactly one registered redirect URI.
// Failures never redirect.
func (r *Resolver) Authorize(ctx context.Context, clientID, redirectURI string) AuthorizeResult {
	client, err := r.Resolve(ctx, clientID)
	if err != nil {
		return AuthorizeResult{ErrorPage: true, Status: http.StatusBadRequest}
	}
	resolved, ok := resolveAuthorizeRedirect(client, redirectURI)
	if !ok {
		return AuthorizeResult{ErrorPage: true, Status: http.StatusBadRequest}
	}
	return AuthorizeResult{Client: client, RedirectURI: resolved, Status: http.StatusOK}
}

func resolveAuthorizeRedirect(client Client, redirectURI string) (string, bool) {
	if redirectURI == "" {
		if len(client.RedirectURIs) != 1 {
			return "", false
		}
		return client.RedirectURIs[0], true
	}
	if !client.AllowsRedirectURI(redirectURI) {
		return "", false
	}
	return redirectURI, true
}

// AuthorizationServerMetadata returns the CIMD fields published in metadata
// and discovery documents.
func AuthorizationServerMetadata() map[string]any {
	return map[string]any{
		"client_id_metadata_document_supported": true,
	}
}

// ConsentLogoURI is the logo a consent page may display. CIMD logo_uri values
// are ignored, so a resolved client never supplies a logo URI.
func ConsentLogoURI(Client) string {
	return ""
}
