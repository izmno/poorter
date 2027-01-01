package clients

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/izmno/poorter/internal/store"
)

const (
	defaultDCRRateLimit      = 10
	defaultDCRUnusedExpiry   = 30 * 24 * time.Hour
	dcrCleanupInterval       = 24 * time.Hour
	maxRegisterBodyBytes     = 8 << 10
	maxClientNameRunes       = 256
	maxRegisteredRedirects   = 10
	registeredClientIDBytes  = 32
	maxTrackedRegisterIPs    = 4096
	registerJSONType         = "application/json"
	errInvalidRedirectURI    = "invalid_redirect_uri"
	errInvalidClientMetadata = "invalid_client_metadata"
	defaultApplicationType   = "web"
	tokenEndpointAuthNone    = "none"
)

// DCRPolicy is the operator dynamic client registration policy.
// Enabled defaults to false. UnusedExpiry defaults to 30 days. RateLimit
// defaults to 10 requests per minute per client address.
type DCRPolicy struct {
	Enabled              bool
	EnabledSet           bool
	RedirectURIAllowlist []string
	UnusedExpiry         time.Duration
	UnusedExpirySet      bool
	RateLimit            int
	RateLimitSet         bool
}

// RegisteredStore persists dynamic client registrations.
type RegisteredStore interface {
	InsertRegisteredClient(ctx context.Context, rec store.RegisteredClient) error
	GetRegisteredClient(ctx context.Context, clientID string) (store.RegisteredClient, error)
	TouchRegisteredClient(ctx context.Context, clientID string, now time.Time) error
	DeleteExpiredRegisteredClients(ctx context.Context, cutoff time.Time) (int, error)
	ListRegisteredClients(ctx context.Context) ([]store.RegisteredClient, error)
}

// NormalizeDCRPolicy applies DCR defaults and copies the allowlist.
func NormalizeDCRPolicy(p DCRPolicy) DCRPolicy {
	out := DCRPolicy{
		Enabled:              p.Enabled,
		EnabledSet:           p.EnabledSet,
		RedirectURIAllowlist: append([]string(nil), p.RedirectURIAllowlist...),
		UnusedExpiry:         p.UnusedExpiry,
		UnusedExpirySet:      p.UnusedExpirySet,
		RateLimit:            p.RateLimit,
		RateLimitSet:         p.RateLimitSet,
	}
	if !out.EnabledSet {
		out.Enabled = false
	}
	if out.UnusedExpiry <= 0 {
		out.UnusedExpiry = defaultDCRUnusedExpiry
	}
	if out.RateLimit <= 0 {
		out.RateLimit = defaultDCRRateLimit
	}
	return out
}

// ValidateDCRPolicy checks the DCR allowlist and numeric settings.
func ValidateDCRPolicy(p DCRPolicy) error {
	if p.RateLimitSet && (p.RateLimit < 1 || p.RateLimit > 10000) {
		return clientErrorf("invalid value for key %q", "dcr.rate_limit")
	}
	if p.UnusedExpirySet && (p.UnusedExpiry < time.Second || p.UnusedExpiry%time.Second != 0) {
		return clientErrorf("invalid value for key %q", "dcr.unused_expiry")
	}
	seen := map[string]struct{}{}
	for i, uri := range p.RedirectURIAllowlist {
		if strings.Contains(uri, "*") {
			return clientErrorf("dcr.redirect_uri_allowlist[%d] is invalid", i)
		}
		if err := ValidateRedirectURI(uri); err != nil {
			return clientErrorf("dcr.redirect_uri_allowlist[%d] is invalid", i)
		}
		if _, dup := seen[uri]; dup {
			return clientErrorf("dcr.redirect_uri_allowlist[%d] is duplicated", i)
		}
		seen[uri] = struct{}{}
	}
	return nil
}

// CleanupInterval is how often expired registrations are removed.
func CleanupInterval() time.Duration {
	return dcrCleanupInterval
}

func (r *Resolver) resolveRegistered(ctx context.Context, clientID string) (Client, error) {
	if r == nil || r.registered == nil || clientID == "" || IsCIMDClientID(clientID) {
		return Client{}, resolveErrorf(true, "invalid_client")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	rec, err := r.registered.GetRegisteredClient(ctx, clientID)
	if err != nil {
		return Client{}, resolveErrorf(true, "invalid_client")
	}
	if r.registeredExpired(rec, r.clock.Now()) {
		return Client{}, resolveErrorf(true, "invalid_client")
	}
	return registeredClient(rec), nil
}

func (r *Resolver) registeredExpired(rec store.RegisteredClient, now time.Time) bool {
	expiry := r.dcr.UnusedExpiry
	if expiry <= 0 {
		expiry = defaultDCRUnusedExpiry
	}
	last := rec.LastUsedAt
	if last.IsZero() {
		last = rec.IssuedAt
	}
	return !now.Before(last.Add(expiry))
}

func registeredClient(rec store.RegisteredClient) Client {
	return Client{
		ID:                     rec.ID,
		RedirectURIs:           append([]string(nil), rec.RedirectURIs...),
		Confidential:           false,
		PreApproved:            false,
		Name:                   rec.Name,
		GrantTypes:             append([]string(nil), rec.GrantTypes...),
		ResponseTypes:          append([]string(nil), rec.ResponseTypes...),
		PostLogoutRedirectURIs: append([]string(nil), rec.PostLogoutRedirectURIs...),
		Registered:             true,
	}
}

// MarkUsed records a successful token issuance for a registered client.
func (r *Resolver) MarkUsed(ctx context.Context, clientID string) {
	if r == nil || r.registered == nil || clientID == "" || IsCIMDClientID(clientID) {
		return
	}
	if r.static != nil {
		if _, ok := r.static.Lookup(clientID); ok {
			return
		}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	_ = r.registered.TouchRegisteredClient(ctx, clientID, r.clock.Now())
}

// CleanupExpired removes unused registrations past the configured expiry.
func (r *Resolver) CleanupExpired(ctx context.Context) (int, error) {
	if r == nil || r.registered == nil {
		return 0, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	expiry := r.dcr.UnusedExpiry
	if expiry <= 0 {
		expiry = defaultDCRUnusedExpiry
	}
	return r.registered.DeleteExpiredRegisteredClients(ctx, r.clock.Now().Add(-expiry))
}

// RunCleanup removes expired registrations at startup and at least once
// every 24 hours until ctx is cancelled.
func (r *Resolver) RunCleanup(ctx context.Context) {
	if r == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	_, _ = r.CleanupExpired(ctx)
	ticker := time.NewTicker(dcrCleanupInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_, _ = r.CleanupExpired(ctx)
		}
	}
}

// RegistrationOptions configures POST /register.
type RegistrationOptions struct {
	Policy     DCRPolicy
	Store      RegisteredStore
	Now        func() time.Time
	RandRead   func([]byte) (int, error)
	OnRegister func()
}

// RegistrationHandler serves POST /register.
type RegistrationHandler struct {
	policy     DCRPolicy
	store      RegisteredStore
	limiter    *ipLimiter
	now        func() time.Time
	randRead   func([]byte) (int, error)
	onRegister func()
}

// NewRegistrationHandler returns a /register handler.
func NewRegistrationHandler(opts RegistrationOptions) *RegistrationHandler {
	policy := NormalizeDCRPolicy(opts.Policy)
	now := opts.Now
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	randRead := opts.RandRead
	if randRead == nil {
		randRead = rand.Read
	}
	return &RegistrationHandler{
		policy:     policy,
		store:      opts.Store,
		limiter:    newIPLimiter(policy.RateLimit, time.Minute),
		now:        now,
		randRead:   randRead,
		onRegister: opts.OnRegister,
	}
}

type registrationRequest struct {
	RedirectURIs            []string `json:"redirect_uris"`
	PostLogoutRedirectURIs  []string `json:"post_logout_redirect_uris"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	ClientName              string   `json:"client_name"`
	ApplicationType         string   `json:"application_type"`
	ClientSecret            string   `json:"client_secret"`
	JWKSURI                 string   `json:"jwks_uri"`
}

type registrationResponse struct {
	ClientID                string   `json:"client_id"`
	ClientIDIssuedAt        int64    `json:"client_id_issued_at"`
	RedirectURIs            []string `json:"redirect_uris"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	ClientName              string   `json:"client_name,omitempty"`
	ApplicationType         string   `json:"application_type,omitempty"`
	PostLogoutRedirectURIs  []string `json:"post_logout_redirect_uris,omitempty"`
}

type registrationError struct {
	Error string `json:"error"`
}

// ServeHTTP writes a registration response or an error.
func (h *RegistrationHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	setRegisterHeaders(w)
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if h == nil || !h.policy.Enabled {
		http.NotFound(w, r)
		return
	}
	if ok, retry := h.limiter.allow(registerClientIP(r.RemoteAddr), h.now()); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(retryAfterSeconds(retry)))
		writeRegisterJSON(w, http.StatusTooManyRequests, registrationError{Error: "temporarily_unavailable"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxRegisterBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeRegisterJSON(w, http.StatusBadRequest, registrationError{Error: errInvalidClientMetadata})
		return
	}
	req, code := parseRegistrationRequest(body)
	if code != "" {
		writeRegisterJSON(w, http.StatusBadRequest, registrationError{Error: code})
		return
	}
	if errCode := validateRegistrationRequest(req, h.policy); errCode != "" {
		writeRegisterJSON(w, http.StatusBadRequest, registrationError{Error: errCode})
		return
	}
	applyRegistrationDefaults(&req)
	if h.store == nil {
		writeRegisterJSON(w, http.StatusInternalServerError, registrationError{Error: "server_error"})
		return
	}
	now := h.now()
	var rec store.RegisteredClient
	for attempt := 0; attempt < 5; attempt++ {
		id, err := h.newClientID()
		if err != nil {
			writeRegisterJSON(w, http.StatusInternalServerError, registrationError{Error: "server_error"})
			return
		}
		rec = store.RegisteredClient{
			ID:                      id,
			Name:                    req.ClientName,
			ApplicationType:         req.ApplicationType,
			RedirectURIs:            append([]string(nil), req.RedirectURIs...),
			PostLogoutRedirectURIs:  append([]string(nil), req.PostLogoutRedirectURIs...),
			GrantTypes:              append([]string(nil), req.GrantTypes...),
			ResponseTypes:           append([]string(nil), req.ResponseTypes...),
			TokenEndpointAuthMethod: tokenEndpointAuthNone,
			IssuedAt:                now,
			LastUsedAt:              now,
		}
		if err := h.store.InsertRegisteredClient(r.Context(), rec); err != nil {
			if uniqueConflict(err) {
				continue
			}
			writeRegisterJSON(w, http.StatusInternalServerError, registrationError{Error: "server_error"})
			return
		}
		if h.onRegister != nil {
			h.onRegister()
		}
		writeRegisterJSON(w, http.StatusCreated, registrationResponse{
			ClientID:                rec.ID,
			ClientIDIssuedAt:        rec.IssuedAt.Unix(),
			RedirectURIs:            rec.RedirectURIs,
			TokenEndpointAuthMethod: tokenEndpointAuthNone,
			GrantTypes:              rec.GrantTypes,
			ResponseTypes:           rec.ResponseTypes,
			ClientName:              rec.Name,
			ApplicationType:         rec.ApplicationType,
			PostLogoutRedirectURIs:  rec.PostLogoutRedirectURIs,
		})
		return
	}
	writeRegisterJSON(w, http.StatusInternalServerError, registrationError{Error: "server_error"})
}

func (h *RegistrationHandler) newClientID() (string, error) {
	buf := make([]byte, registeredClientIDBytes)
	if _, err := h.randRead(buf); err != nil {
		return "", err
	}
	id := base64.RawURLEncoding.EncodeToString(buf)
	if strings.HasPrefix(id, "https://") {
		return "dcr_" + id, nil
	}
	return id, nil
}

func parseRegistrationRequest(body []byte) (registrationRequest, string) {
	var req registrationRequest
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return req, errInvalidClientMetadata
	}
	if forbiddenRegistrationField(body) {
		return req, errInvalidClientMetadata
	}
	if jsonHasDuplicateKeys([]byte(trimmed)) {
		return req, errInvalidClientMetadata
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	if err := dec.Decode(&req); err != nil {
		return req, errInvalidClientMetadata
	}
	if dec.More() {
		return req, errInvalidClientMetadata
	}
	return req, ""
}

func jsonHasDuplicateKeys(body []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(body))
	dup, err := scanJSONValue(dec)
	if err != nil {
		return false
	}
	return dup
}

func scanJSONValue(dec *json.Decoder) (bool, error) {
	tok, err := dec.Token()
	if err != nil {
		return false, err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return false, nil
	}
	switch delim {
	case '{':
		var seen []string
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return false, err
			}
			key, ok := keyTok.(string)
			if !ok {
				return false, io.ErrUnexpectedEOF
			}
			if jsonKeySeen(seen, key) {
				return true, nil
			}
			seen = append(seen, key)
			nested, err := scanJSONValue(dec)
			if err != nil || nested {
				return nested, err
			}
		}
		_, err := dec.Token()
		return false, err
	case '[':
		for dec.More() {
			nested, err := scanJSONValue(dec)
			if err != nil || nested {
				return nested, err
			}
		}
		_, err := dec.Token()
		return false, err
	default:
		return false, nil
	}
}

func jsonKeySeen(seen []string, key string) bool {
	for _, prev := range seen {
		if strings.EqualFold(prev, key) {
			return true
		}
	}
	return false
}

func forbiddenRegistrationField(body []byte) bool {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return true
	}
	for _, key := range []string{"client_secret", "jwks", "jwks_uri", "registration_access_token"} {
		if _, ok := raw[key]; ok {
			return true
		}
	}
	return false
}

func validateRegistrationRequest(req registrationRequest, policy DCRPolicy) string {
	if len(req.RedirectURIs) == 0 {
		return errInvalidRedirectURI
	}
	if len(req.RedirectURIs) > maxRegisteredRedirects {
		return errInvalidRedirectURI
	}
	appType := strings.TrimSpace(req.ApplicationType)
	if appType == "" {
		appType = defaultApplicationType
	}
	if appType != "web" && appType != "native" {
		return errInvalidClientMetadata
	}
	for _, uri := range req.RedirectURIs {
		if err := validateDCRRedirectURI(uri, policy); err != nil {
			return errInvalidRedirectURI
		}
		if appType == "native" && !isLoopbackHTTPRedirect(uri) {
			return errInvalidRedirectURI
		}
	}
	if len(req.PostLogoutRedirectURIs) > maxRegisteredRedirects {
		return errInvalidRedirectURI
	}
	for _, uri := range req.PostLogoutRedirectURIs {
		if err := validateDCRRedirectURI(uri, policy); err != nil {
			return errInvalidRedirectURI
		}
	}
	method := strings.TrimSpace(req.TokenEndpointAuthMethod)
	if method != "" && method != tokenEndpointAuthNone {
		return errInvalidClientMetadata
	}
	if req.ClientSecret != "" || req.JWKSURI != "" {
		return errInvalidClientMetadata
	}
	if len(req.GrantTypes) > 0 {
		for _, grant := range req.GrantTypes {
			if grant != "authorization_code" && grant != "refresh_token" {
				return errInvalidClientMetadata
			}
		}
	}
	if len(req.ResponseTypes) > 0 {
		for _, response := range req.ResponseTypes {
			if response != "code" {
				return errInvalidClientMetadata
			}
		}
	}
	if err := validateClientName(req.ClientName); err != nil {
		return errInvalidClientMetadata
	}
	return ""
}

func applyRegistrationDefaults(req *registrationRequest) {
	if strings.TrimSpace(req.TokenEndpointAuthMethod) == "" {
		req.TokenEndpointAuthMethod = tokenEndpointAuthNone
	}
	if strings.TrimSpace(req.ApplicationType) == "" {
		req.ApplicationType = defaultApplicationType
	}
	if len(req.GrantTypes) == 0 {
		req.GrantTypes = []string{"authorization_code", "refresh_token"}
	}
	if len(req.ResponseTypes) == 0 {
		req.ResponseTypes = []string{"code"}
	}
	req.ClientName = strings.TrimSpace(req.ClientName)
}

func validateDCRRedirectURI(raw string, policy DCRPolicy) error {
	if strings.Contains(raw, "*") {
		return clientErrorf("redirect URI is invalid")
	}
	if err := ValidateRedirectURI(raw); err != nil {
		return err
	}
	if isLoopbackHTTPRedirect(raw) {
		return nil
	}
	for _, allowed := range policy.RedirectURIAllowlist {
		if raw == allowed {
			return nil
		}
	}
	return clientErrorf("redirect URI is invalid")
}

func isLoopbackHTTPRedirect(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	return isLoopbackHTTPURL(u)
}

func validateClientName(name string) error {
	if name == "" {
		return nil
	}
	if !utf8.ValidString(name) {
		return clientErrorf("client_name is invalid")
	}
	if utf8.RuneCountInString(name) > maxClientNameRunes {
		return clientErrorf("client_name is invalid")
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return clientErrorf("client_name is invalid")
		}
	}
	return nil
}

func uniqueConflict(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique constraint") ||
		strings.Contains(msg, "duplicate entry") ||
		strings.Contains(msg, "constraint failed")
}

func setRegisterHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
}

func writeRegisterJSON(w http.ResponseWriter, status int, body any) {
	setRegisterHeaders(w)
	w.Header().Set("Content-Type", registerJSONType)
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	_ = enc.Encode(body)
}

func registerClientIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return host
}

func retryAfterSeconds(d time.Duration) int {
	sec := int(d.Seconds())
	if sec < 1 {
		return 1
	}
	return sec
}

type ipLimiter struct {
	mu     sync.Mutex
	limit  int
	window time.Duration
	maxIPs int
	hits   map[string][]time.Time
	order  []string
}

func newIPLimiter(limit int, window time.Duration) *ipLimiter {
	if limit <= 0 {
		limit = defaultDCRRateLimit
	}
	if window <= 0 {
		window = time.Minute
	}
	return &ipLimiter{
		limit:  limit,
		window: window,
		maxIPs: maxTrackedRegisterIPs,
		hits:   map[string][]time.Time{},
	}
}

func (l *ipLimiter) allow(ip string, now time.Time) (bool, time.Duration) {
	if l == nil {
		return true, 0
	}
	if ip == "" {
		ip = "unknown"
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	cutoff := now.Add(-l.window)
	kept := l.hits[ip][:0]
	for _, hit := range l.hits[ip] {
		if hit.After(cutoff) {
			kept = append(kept, hit)
		}
	}
	if _, seen := l.hits[ip]; !seen {
		l.rememberLocked(ip)
	}
	if len(kept) >= l.limit {
		l.hits[ip] = kept
		retry := l.window - now.Sub(kept[0])
		if retry < time.Second {
			retry = time.Second
		}
		return false, retry
	}
	l.hits[ip] = append(kept, now)
	if len(l.hits) > l.maxIPs {
		l.evictOldestLocked()
	}
	return true, 0
}

func (l *ipLimiter) rememberLocked(ip string) {
	l.order = append(l.order, ip)
	for len(l.hits) >= l.maxIPs && len(l.order) > 0 {
		l.evictOldestLocked()
	}
}

func (l *ipLimiter) evictOldestLocked() {
	for len(l.order) > 0 {
		oldest := l.order[0]
		l.order = l.order[1:]
		if _, ok := l.hits[oldest]; !ok {
			continue
		}
		delete(l.hits, oldest)
		return
	}
}
