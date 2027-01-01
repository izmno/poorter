// Package consent shows the consent page and records the user's decision
// for clients the operator did not pre-approve.
package consent

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/izmno/poorter/internal/clients"
	"github.com/izmno/poorter/internal/oauth"
	"github.com/izmno/poorter/internal/store"
	"github.com/izmno/poorter/internal/web"
)

const (
	consentPath     = "/consent"
	sessionCookie   = "__Host-poorter_session"
	requestLifetime = 10 * time.Minute
	secretBytes     = 32
	maxBodyBytes    = 8 << 10
	defaultRate     = 60
	maxTrackedIPs   = 4096
)

type sessionCtxKey struct{}

// WithSessionHash binds a newly issued session hash to the request that
// starts consent. The callback request does not yet carry the session cookie.
func WithSessionHash(ctx context.Context, sessionHash string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, sessionCtxKey{}, sessionHash)
}

func sessionHashFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	hash, _ := ctx.Value(sessionCtxKey{}).(string)
	return hash
}

// RequestStore persists pending consent requests.
type RequestStore interface {
	InsertConsentRequest(ctx context.Context, rec store.ConsentRequest) error
	LookupConsentRequest(ctx context.Context, requestHash string) (store.ConsentRequest, error)
	ConsumeConsentRequest(ctx context.Context, requestHash string, now time.Time) (store.ConsentRequest, error)
}

// SessionStore loads a valid browser session.
type SessionStore interface {
	UseSession(ctx context.Context, sessionHash string, now time.Time, idle, absolute time.Duration) (store.Session, error)
}

// UserLookup reports whether a stored user is active.
type UserLookup interface {
	UserActive(ctx context.Context, id string) (active bool, found bool, err error)
}

// ClientResolver loads the current client record.
type ClientResolver interface {
	Resolve(ctx context.Context, clientID string) (clients.Client, error)
}

// FingerprintStore persists the fingerprint from a user's last CIMD consent.
type FingerprintStore interface {
	UpsertConsentFingerprint(ctx context.Context, rec store.ConsentFingerprint) error
	LookupConsentFingerprint(ctx context.Context, userID, clientID string) (store.ConsentFingerprint, error)
}

// Finisher issues a code or redirects an authorization error after consent.
type Finisher interface {
	IssueApprovedAuthorization(w http.ResponseWriter, r *http.Request, pending oauth.PendingAuthorization, subject string, authTime time.Time)
	RedirectAuthorizationError(w http.ResponseWriter, pending oauth.PendingAuthorization, code, description string)
}

// Options configures the consent handler.
type Options struct {
	Issuer                  string
	Requests                RequestStore
	Sessions                SessionStore
	Users                   UserLookup
	Clients                 ClientResolver
	Fingerprints            FingerprintStore
	SessionIdleLifetime     time.Duration
	SessionAbsoluteLifetime time.Duration
	RateLimit               int
	Now                     func() time.Time
	RandRead                func([]byte) (int, error)
	Log                     func(msg string)
}

// Handler serves POST /consent and starts the consent page after sign-in.
type Handler struct {
	issuer                  string
	requests                RequestStore
	sessions                SessionStore
	users                   UserLookup
	clients                 ClientResolver
	fingerprints            FingerprintStore
	finisher                Finisher
	sessionIdleLifetime     time.Duration
	sessionAbsoluteLifetime time.Duration
	limiter                 *ipLimiter
	now                     func() time.Time
	randRead                func([]byte) (int, error)
	log                     func(msg string)
	mux                     *http.ServeMux
}

// New returns a consent handler for the configured issuer.
func New(opts Options) *Handler {
	now := opts.Now
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	randRead := opts.RandRead
	if randRead == nil {
		randRead = rand.Read
	}
	idle := opts.SessionIdleLifetime
	if idle <= 0 {
		idle = 12 * time.Hour
	}
	absolute := opts.SessionAbsoluteLifetime
	if absolute <= 0 {
		absolute = 7 * 24 * time.Hour
	}
	rate := opts.RateLimit
	if rate <= 0 {
		rate = defaultRate
	}
	logf := opts.Log
	if logf == nil {
		logf = func(msg string) { log.Print(msg) }
	}
	h := &Handler{
		issuer:                  strings.TrimRight(strings.TrimSpace(opts.Issuer), "/"),
		requests:                opts.Requests,
		sessions:                opts.Sessions,
		users:                   opts.Users,
		clients:                 opts.Clients,
		fingerprints:            opts.Fingerprints,
		sessionIdleLifetime:     idle,
		sessionAbsoluteLifetime: absolute,
		limiter:                 newIPLimiter(rate, time.Minute),
		now:                     now,
		randRead:                randRead,
		log:                     logf,
		mux:                     http.NewServeMux(),
	}
	h.mux.HandleFunc(consentPath, h.serveConsent)
	if prefix := issuerPath(h.issuer); prefix != "" {
		h.mux.HandleFunc(prefix+consentPath, h.serveConsent)
	}
	return h
}

// SetFinisher attaches the authorization handler that issues codes.
func (h *Handler) SetFinisher(f Finisher) {
	h.finisher = f
}

// ServeHTTP writes a consent response or an error.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.isConsentPath(r.URL.Path) && r.Method != http.MethodPost {
		setConsentHeaders(w)
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	h.mux.ServeHTTP(w, r)
}

func (h *Handler) isConsentPath(path string) bool {
	if path == consentPath {
		return true
	}
	prefix := issuerPath(h.issuer)
	return prefix != "" && path == prefix+consentPath
}

// StartConsent stores a pending request and writes the consent page.
func (h *Handler) StartConsent(w http.ResponseWriter, r *http.Request, pending oauth.PendingAuthorization, subject string, authTime time.Time) {
	setConsentHeaders(w)
	if strings.TrimSpace(subject) == "" {
		writeErrorPage(w)
		return
	}
	session, ok := h.requireSession(r, subject)
	if !ok {
		writeErrorPage(w)
		return
	}
	client := pending.Client
	if h.clients != nil && pending.ClientID != "" {
		resolved, err := h.clients.Resolve(r.Context(), pending.ClientID)
		if err != nil {
			writeErrorPage(w)
			return
		}
		client = resolved
	}
	if client.PreApproved {
		writeErrorPage(w)
		return
	}
	storedFingerprint := ""
	if isCIMDClient(client) && h.fingerprints != nil {
		if rec, err := h.fingerprints.LookupConsentFingerprint(r.Context(), session.UserID, pending.ClientID); err == nil {
			storedFingerprint = rec.Fingerprint
		} else if err != store.ErrConsentFingerprintNotFound {
			writeErrorPage(w)
			return
		}
	}
	if !RequiresConsent(client, storedFingerprint) {
		writeErrorPage(w)
		return
	}
	name := strings.TrimSpace(client.Name)
	if name == "" {
		name = pending.ClientID
	}
	requestID, err := h.randomSecret()
	if err != nil {
		writeErrorPage(w)
		return
	}
	csrf, err := h.randomSecret()
	if err != nil {
		writeErrorPage(w)
		return
	}
	if authTime.IsZero() {
		authTime = h.now()
	}
	now := h.now()
	resource := firstResource(pending.Resources)
	if _, ok := redirectOrigin(pending.RedirectURI); !ok {
		writeErrorPage(w)
		return
	}
	displayedFingerprint := ""
	if isCIMDClient(client) {
		displayedFingerprint = Fingerprint(client)
	}
	if h.requests == nil || h.requests.InsertConsentRequest(r.Context(), store.ConsentRequest{
		RequestHash:          store.HashConsentSecret(requestID),
		CSRFHash:             store.HashConsentSecret(csrf),
		SessionHash:          session.SessionHash,
		UserID:               session.UserID,
		ClientID:             pending.ClientID,
		ClientName:           name,
		RedirectURI:          pending.RedirectURI,
		ClientState:          pending.ClientState,
		HasClientState:       pending.HasState,
		CodeChallenge:        pending.CodeChallenge,
		Resource:             resource,
		Scope:                pending.Scope,
		Nonce:                pending.Nonce,
		RedirectURIRequested: pending.RedirectRequested,
		Fingerprint:          displayedFingerprint,
		AuthTime:             authTime,
		CreatedAt:            now,
		ExpiresAt:            now.Add(requestLifetime),
	}) != nil {
		writeErrorPage(w)
		return
	}
	if !setConsentPageHeaders(w, pending.RedirectURI) {
		writeErrorPage(w)
		return
	}
	web.WriteConsent(w, http.StatusOK, web.ConsentPage{
		ClientName:    name,
		ClientID:      pending.ClientID,
		ClientIDHost:  clientIDHost(pending.ClientID),
		RedirectURI:   pending.RedirectURI,
		RedirectHost:  redirectHost(pending.RedirectURI),
		SelfAsserted:  true,
		Scope:         pending.Scope,
		Resource:      resource,
		CodeChallenge: pending.CodeChallenge,
		RequestID:     requestID,
		CSRFToken:     csrf,
		Action:        consentAction(h.issuer),
	})
}

func (h *Handler) serveConsent(w http.ResponseWriter, r *http.Request) {
	setConsentHeaders(w)
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if ok, retry := h.limiter.allow(clientIP(r), h.now()); !ok {
		w.Header().Set("Retry-After", retryAfter(retry))
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	if err := r.ParseForm(); err != nil {
		writeErrorPage(w)
		return
	}
	if !h.originAllowed(r) {
		writeErrorPage(w)
		return
	}
	requestID := r.PostForm.Get("consent_request")
	csrf := r.PostForm.Get("csrf_token")
	decision := r.PostForm.Get("decision")
	if requestID == "" || csrf == "" || (decision != "approve" && decision != "deny") {
		writeErrorPage(w)
		return
	}
	if h.requests == nil {
		writeErrorPage(w)
		return
	}
	rec, err := h.requests.LookupConsentRequest(r.Context(), store.HashConsentSecret(requestID))
	if err != nil {
		writeErrorPage(w)
		return
	}
	now := h.now()
	if !rec.DecidedAt.IsZero() || !rec.ExpiresAt.After(now) || now.Sub(rec.CreatedAt) > requestLifetime {
		writeErrorPage(w)
		return
	}
	session, ok := h.requireSession(r, rec.UserID)
	if !ok || session.SessionHash != rec.SessionHash {
		writeErrorPage(w)
		return
	}
	if !hashEqual(rec.CSRFHash, store.HashConsentSecret(csrf)) {
		writeErrorPage(w)
		return
	}
	if !pendingMatches(r, rec) {
		writeErrorPage(w)
		return
	}
	if decision == "approve" {
		changed, err := h.cimdFingerprintChanged(r, rec)
		if err != nil {
			writeErrorPage(w)
			return
		}
		if changed {
			if _, consumeErr := h.requests.ConsumeConsentRequest(r.Context(), rec.RequestHash, now); consumeErr != nil {
				writeErrorPage(w)
				return
			}
			h.StartConsent(w, r, pendingFromConsent(rec), rec.UserID, rec.AuthTime)
			return
		}
	}
	consumed, err := h.requests.ConsumeConsentRequest(r.Context(), rec.RequestHash, now)
	if err != nil {
		writeErrorPage(w)
		return
	}
	pending := pendingFromConsent(consumed)
	if h.finisher == nil {
		writeErrorPage(w)
		return
	}
	if decision == "deny" {
		h.log("consent denied")
		h.finisher.RedirectAuthorizationError(w, pending, "access_denied", "the user denied the request")
		return
	}
	if err := h.storeCIMDFingerprint(r.Context(), consumed); err != nil {
		writeErrorPage(w)
		return
	}
	h.finisher.IssueApprovedAuthorization(w, r, pending, consumed.UserID, consumed.AuthTime)
}

func (h *Handler) cimdFingerprintChanged(r *http.Request, rec store.ConsentRequest) (bool, error) {
	if h.clients == nil {
		return rec.Fingerprint != "", nil
	}
	client, err := h.clients.Resolve(r.Context(), rec.ClientID)
	if err != nil {
		return false, err
	}
	if !isCIMDClient(client) {
		return false, nil
	}
	return rec.Fingerprint == "" || Fingerprint(client) != rec.Fingerprint, nil
}

func (h *Handler) storeCIMDFingerprint(ctx context.Context, rec store.ConsentRequest) error {
	if rec.Fingerprint == "" {
		return nil
	}
	if h.fingerprints == nil {
		return store.ErrConsentFingerprintNotFound
	}
	return h.fingerprints.UpsertConsentFingerprint(ctx, store.ConsentFingerprint{
		UserID:      rec.UserID,
		ClientID:    rec.ClientID,
		Fingerprint: rec.Fingerprint,
		ConsentedAt: h.now(),
	})
}

func (h *Handler) requireSession(r *http.Request, subject string) (store.Session, bool) {
	if h.sessions == nil {
		return store.Session{}, false
	}
	hash := sessionHashFromContext(r.Context())
	if hash == "" {
		cookie, err := r.Cookie(sessionCookie)
		if err != nil || cookie.Value == "" {
			return store.Session{}, false
		}
		hash = store.HashSessionID(cookie.Value)
	}
	rec, err := h.sessions.UseSession(r.Context(), hash, h.now(), h.sessionIdleLifetime, h.sessionAbsoluteLifetime)
	if err != nil {
		return store.Session{}, false
	}
	if rec.UserID != subject {
		return store.Session{}, false
	}
	if h.users != nil {
		active, found, err := h.users.UserActive(r.Context(), rec.UserID)
		if err != nil || !found || !active {
			return store.Session{}, false
		}
	}
	return rec, true
}

func (h *Handler) originAllowed(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" || origin == "null" {
		return true
	}
	want, err := url.Parse(h.issuer)
	if err != nil || want.Scheme == "" || want.Host == "" {
		return false
	}
	got, err := url.Parse(origin)
	if err != nil {
		return false
	}
	return strings.EqualFold(got.Scheme, want.Scheme) && strings.EqualFold(got.Host, want.Host)
}

func (h *Handler) randomSecret() (string, error) {
	buf := make([]byte, secretBytes)
	if _, err := h.randRead(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func pendingMatches(r *http.Request, rec store.ConsentRequest) bool {
	if !formMatches(r, "client_id", rec.ClientID) {
		return false
	}
	if !formMatches(r, "redirect_uri", rec.RedirectURI) {
		return false
	}
	if !formMatches(r, "scope", rec.Scope) {
		return false
	}
	if !formMatches(r, "resource", rec.Resource) {
		return false
	}
	if !formMatches(r, "code_challenge", rec.CodeChallenge) {
		return false
	}
	return true
}

func formMatches(r *http.Request, key, want string) bool {
	values, ok := r.PostForm[key]
	if !ok {
		return true
	}
	if len(values) != 1 {
		return false
	}
	return values[0] == want
}

func pendingFromConsent(rec store.ConsentRequest) oauth.PendingAuthorization {
	var resources []string
	if rec.Resource != "" {
		resources = []string{rec.Resource}
	}
	return oauth.PendingAuthorization{
		ClientID:          rec.ClientID,
		RedirectURI:       rec.RedirectURI,
		ClientState:       rec.ClientState,
		HasState:          rec.HasClientState,
		CodeChallenge:     rec.CodeChallenge,
		Resources:         resources,
		Scope:             rec.Scope,
		Nonce:             rec.Nonce,
		Client:            clients.Client{ID: rec.ClientID, Name: rec.ClientName, PreApproved: false},
		RedirectRequested: rec.RedirectURIRequested,
	}
}

func firstResource(resources []string) string {
	if len(resources) == 1 {
		return resources[0]
	}
	return ""
}

func consentAction(issuer string) string {
	if prefix := issuerPath(issuer); prefix != "" {
		return prefix + consentPath
	}
	return consentPath
}

func hashEqual(stored, got string) bool {
	if len(stored) != len(got) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(stored), []byte(got)) == 1
}

func writeErrorPage(w http.ResponseWriter) {
	setConsentHeaders(w)
	web.WriteAuthorizationError(w, http.StatusBadRequest)
}

func setConsentHeaders(w http.ResponseWriter) {
	web.SetHeaders(w, web.ConsentErrorHeaders())
}

func setConsentPageHeaders(w http.ResponseWriter, redirectURI string) bool {
	origin, ok := redirectOrigin(redirectURI)
	if !ok {
		return false
	}
	web.SetHeaders(w, web.ConsentPageHeaders(origin))
	return true
}

func redirectOrigin(redirectURI string) (string, bool) {
	if clients.ValidateRedirectURI(redirectURI) != nil {
		return "", false
	}
	u, err := url.Parse(redirectURI)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", false
	}
	origin := u.Scheme + "://" + u.Host
	if strings.ContainsAny(origin, " \t\r\n;'\"") {
		return "", false
	}
	return origin, true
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

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func retryAfter(d time.Duration) string {
	sec := int(d.Seconds())
	if sec < 1 {
		sec = 1
	}
	return strconv.Itoa(sec)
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
	return &ipLimiter{
		limit:  limit,
		window: window,
		maxIPs: maxTrackedIPs,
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
