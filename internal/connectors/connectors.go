// Package connectors starts and finishes upstream sign-in. The generic
// oidc connector is the only type in this change. Outbound calls to an
// upstream provider go through the SSRF-safe fetcher.
package connectors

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
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/izmno/poorter/internal/clients"
	"github.com/izmno/poorter/internal/consent"
	"github.com/izmno/poorter/internal/fetch"
	"github.com/izmno/poorter/internal/limit"
	"github.com/izmno/poorter/internal/oauth"
	"github.com/izmno/poorter/internal/store"
	"github.com/izmno/poorter/internal/web"
)

const (
	callbackPrefix = "/callback/"
	cookieName     = "__Host-poorter-upstream"
	sessionCookie  = "__Host-poorter_session"
	stateLifetime  = 10 * time.Minute
	stateBytes     = 32
	nonceBytes     = 32
	verifierBytes  = 32
	sessionBytes   = 32

	defaultSessionIdleLifetime     = 12 * time.Hour
	defaultSessionAbsoluteLifetime = 7 * 24 * time.Hour
)

// Identity is a verified upstream identity. Email, EmailVerified and
// DisplayName are copied from the verified token for sign-up and linking.
// The raw claims map stays in memory and is not persisted.
type Identity struct {
	Issuer        string
	Subject       string
	AuthTime      time.Time
	Email         string
	EmailVerified bool
	DisplayName   string
	Claims        map[string]any
}

// Connector starts upstream sign-in and finishes it with a verified identity.
type Connector interface {
	Name() string
	Issuer() string
	CallbackIssRequired(ctx context.Context) (bool, error)
	Start(ctx context.Context, pending oauth.PendingAuthorization) (StartResult, error)
	Finish(ctx context.Context, rec store.UpstreamState, code string) (Identity, error)
}

// StartResult is the upstream redirect produced when sign-in starts.
type StartResult struct {
	RedirectURL  string
	State        string
	Nonce        string
	PKCEVerifier string
	CookieNonce  string
}

// Fetcher is the outbound HTTP client used for discovery, JWKS, and tokens.
type Fetcher interface {
	Fetch(ctx context.Context, rawURL string) (fetch.Result, error)
	PostForm(ctx context.Context, rawURL, formBody string) (fetch.Result, error)
}

// StateStore persists pending upstream sign-in records.
type StateStore interface {
	InsertUpstreamState(ctx context.Context, rec store.UpstreamState) error
	LookupUpstreamState(ctx context.Context, stateHash string) (store.UpstreamState, error)
	ConsumeUpstreamState(ctx context.Context, stateHash string, now time.Time) (store.UpstreamState, error)
}

// Completer finishes or fails a pending Poorter authorization.
type Completer interface {
	CompleteAuthorization(w http.ResponseWriter, r *http.Request, pending oauth.PendingAuthorization, subject string, authTime time.Time)
	RedirectAuthorizationError(w http.ResponseWriter, pending oauth.PendingAuthorization, code, description string)
}

// Config is one configured oidc connector. ClientSecret is held only in
// memory and must never be written to logs or error messages.
type Config struct {
	Name         string
	Type         string
	Issuer       string
	ClientID     string
	ClientSecret string
	Scopes       []string
	SubjectClaim string
	EmailClaim   string
	NameClaim    string
	TrustEmail   bool
}

// AccountResolver maps a verified upstream identity to a Poorter user.
type AccountResolver interface {
	ResolveSignIn(ctx context.Context, req store.SignInRequest) (store.User, error)
}

// SessionStore persists hashed browser SSO sessions.
type SessionStore interface {
	InsertSession(ctx context.Context, rec store.Session) error
	UseSession(ctx context.Context, sessionHash string, now time.Time, idle, absolute time.Duration) (store.Session, error)
	RevokeSession(ctx context.Context, sessionHash string, now time.Time) error
}

// Options configures the callback handler and oidc connectors.
type Options struct {
	Issuer                  string
	Connectors              []Config
	States                  StateStore
	Accounts                AccountResolver
	SignupPolicy            string
	AllowedEmails           []string
	AllowedDomains          []string
	Fetch                   Fetcher
	Now                     func() time.Time
	Log                     *log.Logger
	Sessions                SessionStore
	SessionIdleLifetime     time.Duration
	SessionAbsoluteLifetime time.Duration
	RandRead                func([]byte) (int, error)
	RateLimit               int
	BodyLimit               int64
	TrustedProxies          []string
}

// Handler serves /callback/{connector} and starts sign-in for /authorize.
type Handler struct {
	issuer                  string
	connectors              map[string]Connector
	order                   []string
	states                  StateStore
	accounts                AccountResolver
	signupPolicy            string
	allowedEmails           []string
	allowedDomains          []string
	trustEmail              map[string]bool
	completer               Completer
	now                     func() time.Time
	log                     *log.Logger
	sessions                SessionStore
	sessionIdleLifetime     time.Duration
	sessionAbsoluteLifetime time.Duration
	randRead                func([]byte) (int, error)
	gate                    limit.Gate
}

// New builds oidc connectors from config.
func New(opts Options) (*Handler, error) {
	now := opts.Now
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	fetcher := opts.Fetch
	if fetcher == nil {
		fetcher = fetch.New()
	}
	logger := opts.Log
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	idle := opts.SessionIdleLifetime
	if idle <= 0 {
		idle = defaultSessionIdleLifetime
	}
	absolute := opts.SessionAbsoluteLifetime
	if absolute <= 0 {
		absolute = defaultSessionAbsoluteLifetime
	}
	randRead := opts.RandRead
	if randRead == nil {
		randRead = rand.Read
	}
	rate := opts.RateLimit
	if rate <= 0 {
		rate = limit.DefaultCallbackRate
	}
	body := opts.BodyLimit
	if body <= 0 {
		body = limit.DefaultBody
	}
	proxies, err := limit.ParseProxies(opts.TrustedProxies)
	if err != nil {
		proxies = &limit.Proxies{}
	}
	h := &Handler{
		issuer:                  strings.TrimRight(strings.TrimSpace(opts.Issuer), "/"),
		connectors:              map[string]Connector{},
		states:                  opts.States,
		accounts:                opts.Accounts,
		signupPolicy:            opts.SignupPolicy,
		allowedEmails:           append([]string(nil), opts.AllowedEmails...),
		allowedDomains:          append([]string(nil), opts.AllowedDomains...),
		trustEmail:              map[string]bool{},
		now:                     now,
		log:                     logger,
		sessions:                opts.Sessions,
		sessionIdleLifetime:     idle,
		sessionAbsoluteLifetime: absolute,
		randRead:                randRead,
	}
	h.gate = limit.Gate{
		Limiter: limit.NewLimiter(rate, limit.Window),
		Body:    body,
		Proxies: proxies,
		Now:     h.now,
	}
	for _, cfg := range opts.Connectors {
		if cfg.Type != "" && cfg.Type != "oidc" {
			return nil, errUnknownType
		}
		conn, err := newOIDCConnector(cfg, h.issuer, fetcher, now)
		if err != nil {
			return nil, err
		}
		if _, dup := h.connectors[conn.Name()]; dup {
			return nil, errDuplicateName
		}
		h.connectors[conn.Name()] = conn
		h.trustEmail[conn.Name()] = cfg.TrustEmail
		h.order = append(h.order, conn.Name())
	}
	return h, nil
}

// SetCompleter attaches the authorization handler that issues codes.
func (h *Handler) SetCompleter(c Completer) {
	h.completer = c
}

// BeginSignIn starts upstream sign-in for a validated authorization request.
func (h *Handler) BeginSignIn(w http.ResponseWriter, r *http.Request, pending oauth.PendingAuthorization) {
	if h == nil || len(h.order) == 0 {
		writeErrorPage(w, http.StatusBadRequest)
		return
	}
	if h.continueSession(w, r, pending) {
		return
	}
	conn := h.connectors[h.order[0]]
	started, err := conn.Start(r.Context(), pending)
	if err != nil {
		h.log.Printf("upstream sign-in start failed")
		writeErrorPage(w, http.StatusBadRequest)
		return
	}
	now := h.now()
	rec := store.UpstreamState{
		StateHash:         hashValue(started.State),
		Connector:         conn.Name(),
		CookieHash:        hashValue(started.CookieNonce),
		PKCEVerifier:      started.PKCEVerifier,
		Nonce:             started.Nonce,
		ClientID:          pending.ClientID,
		RedirectURI:       pending.RedirectURI,
		ClientState:       pending.ClientState,
		HasClientState:    pending.HasState,
		CodeChallenge:     pending.CodeChallenge,
		Resource:          encodeResources(pending.Resources),
		Scope:             pending.Scope,
		ClientNonce:       pending.Nonce,
		PreApproved:       pending.Client.PreApproved,
		RedirectRequested: pending.RedirectRequested,
		CreatedAt:         now,
		ExpiresAt:         now.Add(stateLifetime),
	}
	if h.states == nil || h.states.InsertUpstreamState(r.Context(), rec) != nil {
		writeErrorPage(w, http.StatusBadRequest)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    started.CookieNonce,
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(stateLifetime.Seconds()),
	})
	setCallbackHeaders(w)
	w.Header().Set("Location", started.RedirectURL)
	w.WriteHeader(http.StatusFound)
}

// ServeHTTP handles GET /callback/{connector}.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	name, ok := callbackName(h.issuer, r.URL.Path)
	if !ok {
		writeErrorPage(w, http.StatusNotFound)
		return
	}
	if r.Method != http.MethodGet {
		setCallbackHeaders(w)
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	result, retry := h.gate.Check(w, r)
	switch result {
	case limit.TooManyRequests:
		setCallbackHeaders(w)
		w.Header().Set("Retry-After", limit.RetryAfter(retry))
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	case limit.BodyTooLarge:
		setCallbackHeaders(w)
		http.Error(w, "request entity too large", http.StatusRequestEntityTooLarge)
		return
	case limit.BodyUnreadable:
		writeErrorPage(w, http.StatusBadRequest)
		return
	}
	conn, found := h.connectors[name]
	if !found {
		writeErrorPage(w, http.StatusNotFound)
		return
	}
	h.serveCallback(w, r, conn)
}

func (h *Handler) serveCallback(w http.ResponseWriter, r *http.Request, conn Connector) {
	query := r.URL.Query()
	state := query.Get("state")
	if state == "" {
		writeErrorPage(w, http.StatusBadRequest)
		return
	}
	rec, err := h.states.LookupUpstreamState(r.Context(), hashValue(state))
	if err != nil {
		writeErrorPage(w, http.StatusBadRequest)
		return
	}
	if rec.Connector != conn.Name() {
		writeErrorPage(w, http.StatusBadRequest)
		return
	}
	now := h.now()
	if now.After(rec.ExpiresAt) || now.Sub(rec.CreatedAt) > stateLifetime {
		writeErrorPage(w, http.StatusBadRequest)
		return
	}
	if !rec.ConsumedAt.IsZero() {
		writeErrorPage(w, http.StatusBadRequest)
		return
	}
	cookie, cookieErr := r.Cookie(cookieName)
	if cookieErr != nil || cookie.Value == "" || !hashEqual(rec.CookieHash, hashValue(cookie.Value)) {
		writeErrorPage(w, http.StatusBadRequest)
		return
	}

	if err := h.checkCallbackIss(r.Context(), conn, query.Get("iss"), query.Has("iss")); err != nil {
		writeErrorPage(w, http.StatusBadRequest)
		return
	}

	consumed, err := h.states.ConsumeUpstreamState(r.Context(), rec.StateHash, now)
	if err != nil {
		writeErrorPage(w, http.StatusBadRequest)
		return
	}

	pending := pendingFromState(consumed)
	if upstreamErr := query.Get("error"); upstreamErr != "" {
		h.finishClientError(w, pending, upstreamErr)
		return
	}
	code := query.Get("code")
	if code == "" {
		writeErrorPage(w, http.StatusBadRequest)
		return
	}
	identity, err := conn.Finish(r.Context(), consumed, code)
	if err != nil {
		h.log.Printf("upstream sign-in failed")
		writeErrorPage(w, http.StatusBadRequest)
		return
	}
	if h.completer == nil {
		writeErrorPage(w, http.StatusBadRequest)
		return
	}
	clearCookie(w)
	if h.accounts == nil {
		writeErrorPage(w, http.StatusBadRequest)
		return
	}
	user, err := h.accounts.ResolveSignIn(r.Context(), store.SignInRequest{
		Connector:      conn.Name(),
		Issuer:         identity.Issuer,
		Subject:        identity.Subject,
		Email:          identity.Email,
		EmailVerified:  identity.EmailVerified,
		DisplayName:    identity.DisplayName,
		IdentityType:   "oidc",
		TrustEmail:     h.trustEmail[conn.Name()],
		Policy:         h.signupPolicy,
		AllowedEmails:  h.allowedEmails,
		AllowedDomains: h.allowedDomains,
		Now:            h.now(),
	})
	if err != nil {
		if errors.Is(err, store.ErrSignUpDenied) || errors.Is(err, store.ErrUserDisabled) {
			h.completer.RedirectAuthorizationError(w, pending, "access_denied", "sign-up is not allowed")
			return
		}
		h.log.Printf("sign-in account resolution failed")
		writeErrorPage(w, http.StatusBadRequest)
		return
	}
	authTime := identity.AuthTime
	if authTime.IsZero() {
		authTime = h.now()
	}
	sessionHash, err := h.issueSession(w, r, user.ID, authTime)
	if err != nil {
		h.log.Printf("session create failed")
		writeErrorPage(w, http.StatusBadRequest)
		return
	}
	if sessionHash != "" {
		r = r.WithContext(consent.WithSessionHash(r.Context(), sessionHash))
	}
	h.completer.CompleteAuthorization(w, r, pending, user.ID, authTime)
}

func (h *Handler) checkCallbackIss(ctx context.Context, conn Connector, iss string, hasIss bool) error {
	if hasIss && iss != conn.Issuer() {
		return errCallbackIss
	}
	required, err := conn.CallbackIssRequired(ctx)
	if err != nil {
		return err
	}
	if required && (!hasIss || iss == "") {
		return errCallbackIss
	}
	return nil
}

func (h *Handler) finishClientError(w http.ResponseWriter, pending oauth.PendingAuthorization, upstreamErr string) {
	code := "server_error"
	if upstreamErr == "access_denied" {
		code = "access_denied"
	}
	if h.completer == nil {
		writeErrorPage(w, http.StatusBadRequest)
		return
	}
	clearCookie(w)
	h.completer.RedirectAuthorizationError(w, pending, code, "upstream sign-in failed")
}

func pendingFromState(rec store.UpstreamState) oauth.PendingAuthorization {
	return oauth.PendingAuthorization{
		ClientID:          rec.ClientID,
		RedirectURI:       rec.RedirectURI,
		ClientState:       rec.ClientState,
		HasState:          rec.HasClientState,
		CodeChallenge:     rec.CodeChallenge,
		Resources:         decodeResources(rec.Resource),
		Scope:             rec.Scope,
		Nonce:             rec.ClientNonce,
		Client:            clients.Client{ID: rec.ClientID, PreApproved: rec.PreApproved},
		RedirectRequested: rec.RedirectRequested,
	}
}

func callbackName(issuer, path string) (string, bool) {
	if strings.HasPrefix(path, callbackPrefix) {
		name := strings.TrimPrefix(path, callbackPrefix)
		if name == "" || strings.Contains(name, "/") {
			return "", false
		}
		return name, true
	}
	prefix := issuerPath(issuer)
	if prefix != "" && strings.HasPrefix(path, prefix+callbackPrefix) {
		name := strings.TrimPrefix(path, prefix+callbackPrefix)
		if name == "" || strings.Contains(name, "/") {
			return "", false
		}
		return name, true
	}
	return "", false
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

func (h *Handler) continueSession(w http.ResponseWriter, r *http.Request, pending oauth.PendingAuthorization) bool {
	if h.sessions == nil || h.completer == nil {
		return false
	}
	cookie, err := r.Cookie(sessionCookie)
	if err != nil || cookie.Value == "" {
		return false
	}
	rec, err := h.sessions.UseSession(r.Context(), store.HashSessionID(cookie.Value), h.now(), h.sessionIdleLifetime, h.sessionAbsoluteLifetime)
	if err != nil {
		return false
	}
	authTime := rec.AuthTime
	if authTime.IsZero() {
		authTime = rec.CreatedAt
	}
	r = r.WithContext(consent.WithSessionHash(r.Context(), rec.SessionHash))
	h.completer.CompleteAuthorization(w, r, pending, rec.UserID, authTime)
	return true
}

func (h *Handler) issueSession(w http.ResponseWriter, r *http.Request, userID string, authTime time.Time) (string, error) {
	if h.sessions == nil {
		return "", nil
	}
	now := h.now()
	if cookie, err := r.Cookie(sessionCookie); err == nil && cookie.Value != "" {
		if err := h.sessions.RevokeSession(r.Context(), store.HashSessionID(cookie.Value), now); err != nil {
			return "", err
		}
	}
	id, err := randomSessionID(h.randRead)
	if err != nil {
		return "", err
	}
	sessionHash := store.HashSessionID(id)
	if err := h.sessions.InsertSession(r.Context(), store.Session{
		SessionHash: sessionHash,
		UserID:      userID,
		CreatedAt:   now,
		LastUsedAt:  now,
		AuthTime:    authTime,
	}); err != nil {
		return "", err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    id,
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(h.sessionAbsoluteLifetime.Seconds()),
	})
	return sessionHash, nil
}

func randomSessionID(randRead func([]byte) (int, error)) (string, error) {
	buf := make([]byte, sessionBytes)
	if _, err := randRead(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func hashValue(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func hashEqual(stored, got string) bool {
	if len(stored) != len(got) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(stored), []byte(got)) == 1
}

func encodeResources(resources []string) string {
	if len(resources) == 0 {
		return "[]"
	}
	body, err := json.Marshal(resources)
	if err != nil {
		return "[]"
	}
	return string(body)
}

func decodeResources(stored string) []string {
	if strings.TrimSpace(stored) == "" {
		return nil
	}
	var resources []string
	if err := json.Unmarshal([]byte(stored), &resources); err != nil {
		return nil
	}
	return resources
}

func writeErrorPage(w http.ResponseWriter, status int) {
	setCallbackHeaders(w)
	web.WriteSignInError(w, status)
}

func setCallbackHeaders(w http.ResponseWriter) {
	web.SetHeaders(w, web.ErrorHeaders())
}

func clearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    "",
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

type constError string

func (e constError) Error() string { return string(e) }

const (
	errUnknownType   constError = "unknown connector type"
	errDuplicateName constError = "duplicate connector name"
	errCallbackIss   constError = "callback issuer mismatch"
)
