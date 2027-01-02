// Package oauth serves the authorization, token, revocation, and logout
// endpoints, issues single-use PKCE authorization codes, and rotates hashed
// refresh tokens.
package oauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/izmno/poorter/internal/clients"
	"github.com/izmno/poorter/internal/fetch"
	"github.com/izmno/poorter/internal/limit"
	"github.com/izmno/poorter/internal/store"
	"github.com/izmno/poorter/internal/web"
)

const (
	authorizePath                  = "/authorize"
	tokenPath                      = "/token"
	revokePath                     = "/revoke"
	logoutPath                     = "/logout"
	sessionCookieName              = "__Host-poorter_session"
	logoutCSRFCookieName           = "__Host-poorter_logout"
	defaultSessionIdleLifetime     = 12 * time.Hour
	defaultSessionAbsoluteLifetime = 7 * 24 * time.Hour
	logoutCSRFBytes                = 32
	maxLogoutBodyBytes             = 64 << 10
	codeLifetime                   = 60 * time.Second
	defaultAccessTokenLifetime     = 10 * time.Minute
	defaultRefreshIdleLifetime     = 14 * 24 * time.Hour
	defaultRefreshAbsoluteLifetime = 90 * 24 * time.Hour
	codeBytes                      = 32
	maxNonceChars                  = 512
	maxResourceBytes               = 2048
)

var allowedScopes = map[string]struct{}{
	"openid":         {},
	"profile":        {},
	"email":          {},
	"offline_access": {},
}

// CodeStore persists hashed authorization codes.
type CodeStore interface {
	InsertAuthorizationCode(ctx context.Context, rec store.AuthorizationCode) error
	ConsumeAuthorizationCode(ctx context.Context, codeHash string, now time.Time) (store.AuthorizationCode, error)
	GetAuthorizationCode(ctx context.Context, codeHash string) (store.AuthorizationCode, error)
}

// TokenStore records issued access tokens and revokes them after a code replay
// or a revocation request.
type TokenStore interface {
	InsertAccessToken(ctx context.Context, rec store.AccessToken) error
	GetAccessToken(ctx context.Context, jti string) (store.AccessToken, error)
	RevokeAccessTokensForCode(ctx context.Context, codeHash string, now time.Time) error
	AccessTokenRevoked(ctx context.Context, jti string) (bool, error)
}

// UserLookup reports whether a stored user is active.
type UserLookup interface {
	UserActive(ctx context.Context, id string) (active bool, found bool, err error)
}

// TokenIssueGuard re-checks user state and grant revocation after tokens are stored.
type TokenIssueGuard interface {
	ConfirmTokenIssue(ctx context.Context, subject, codeHash string, now time.Time) error
}

// RefreshStore persists hashed refresh tokens and rotates them atomically.
type RefreshStore interface {
	InsertRefreshToken(ctx context.Context, rec store.RefreshToken) error
	GetRefreshToken(ctx context.Context, tokenHash string) (store.RefreshToken, error)
	RotateRefreshToken(ctx context.Context, oldHash, clientID string, next store.RefreshToken, now time.Time, idle, absolute time.Duration) (store.RefreshToken, error)
	RevokeRefreshGrant(ctx context.Context, grantID string, now time.Time) error
	RefreshGrantRevoked(ctx context.Context, grantID string) (bool, error)
}

// ClientResolver resolves a client and validates the redirect URI.
type ClientResolver interface {
	Authorize(ctx context.Context, clientID, redirectURI string) clients.AuthorizeResult
	Resolve(ctx context.Context, clientID string) (clients.Client, error)
}

type clientUseMarker interface {
	MarkUsed(ctx context.Context, clientID string)
}

// PublishedKeyStore loads the public signing keys used to verify access tokens.
type PublishedKeyStore interface {
	ListPublishedKeyRecords(ctx context.Context) ([]store.PublishedKeyRecord, error)
}

// SessionStore loads and revokes hashed browser SSO sessions.
type SessionStore interface {
	GetSession(ctx context.Context, sessionHash string) (store.Session, error)
	RevokeSession(ctx context.Context, sessionHash string, now time.Time) error
}

// TokenSigner signs compact JWTs with the active signing key.
type TokenSigner interface {
	CurrentKey(ctx context.Context) (kid, alg string, err error)
	Sign(ctx context.Context, input []byte) (signature []byte, kid, alg string, err error)
	SignKID(ctx context.Context, kid string, input []byte) (signature []byte, alg string, err error)
}

// SignInResult is the authenticated subject after a successful sign-in.
type SignInResult struct {
	Subject  string
	AuthTime time.Time
}

// SignInFunc completes the upstream sign-in step. A nil function means
// sign-in is not available yet, and a validated request cannot complete.
type SignInFunc func(ctx context.Context, r *http.Request) (SignInResult, error)

// PendingAuthorization is a validated authorization request waiting for
// upstream sign-in to finish.
type PendingAuthorization struct {
	ClientID          string
	RedirectURI       string
	ClientState       string
	HasState          bool
	CodeChallenge     string
	Resources         []string
	Scope             string
	Nonce             string
	Client            clients.Client
	RedirectRequested bool
}

// BeginSignInFunc starts upstream sign-in after /authorize validation.
// It must write the response. A nil function leaves the SignIn hook in
// charge of completing the request.
type BeginSignInFunc func(w http.ResponseWriter, r *http.Request, pending PendingAuthorization)

// ConsentAllows reports whether a validated authorization may continue
// without an interactive consent step. A pre-approved static client skips
// consent. Any other client needs a consent decision.
func ConsentAllows(client clients.Client) bool {
	return client.PreApproved
}

// StartConsentFunc shows the consent page for a signed-in user. It must
// write the response.
type StartConsentFunc func(w http.ResponseWriter, r *http.Request, pending PendingAuthorization, subject string, authTime time.Time)

// AllowResourceFunc reports whether a syntactically valid resource URI is
// allowed. A nil function means syntactic checks only.
type AllowResourceFunc func(resource string) bool

// Options configures the authorization and token handler.
type Options struct {
	Issuer                  string
	Audience                string
	Clients                 ClientResolver
	Codes                   CodeStore
	Tokens                  TokenStore
	Users                   UserLookup
	IssueGuard              TokenIssueGuard
	Keys                    PublishedKeyStore
	Signer                  TokenSigner
	SignIn                  SignInFunc
	BeginSignIn             BeginSignInFunc
	StartConsent            StartConsentFunc
	AllowResource           AllowResourceFunc
	AllowedResources        []string
	AccessTokenLifetime     time.Duration
	RefreshIdleLifetime     time.Duration
	RefreshAbsoluteLifetime time.Duration
	TokenRateLimit          int
	AuthorizeRateLimit      int
	RevokeRateLimit         int
	AuthorizeBodyLimit      int64
	TokenBodyLimit          int64
	RevokeBodyLimit         int64
	TrustedProxies          []string
	Now                     func() time.Time
	RandRead                func([]byte) (int, error)
	Log                     func(msg string)
	OnRefreshReuse          func()
	Refresh                 RefreshStore
	Sessions                SessionStore
	SessionIdleLifetime     time.Duration
	SessionAbsoluteLifetime time.Duration
}

// Handler serves GET /authorize, POST /token, POST /revoke, and /logout.
type Handler struct {
	issuer                   string
	audience                 string
	clients                  ClientResolver
	codes                    CodeStore
	tokens                   TokenStore
	refresh                  RefreshStore
	users                    UserLookup
	issueGuard               TokenIssueGuard
	keys                     PublishedKeyStore
	signer                   TokenSigner
	signIn                   SignInFunc
	beginSignIn              BeginSignInFunc
	startConsent             StartConsentFunc
	allowResource            AllowResourceFunc
	allowedResources         []string
	accessTokenLifetime      time.Duration
	refreshIdleLifetime      time.Duration
	refreshAbsoluteLifetime  time.Duration
	sessions                 SessionStore
	sessionIdleLifetime      time.Duration
	sessionAbsoluteLifetime  time.Duration
	onRefreshReuse           func()
	authorizeGate            limit.Gate
	tokenGate                limit.Gate
	revokeGate               limit.Gate
	now                      func() time.Time
	randRead                 func([]byte) (int, error)
	log                      func(msg string)
	beforeStoreToken         func()
	beforeStoreRefreshAccess func()
	mux                      *http.ServeMux
}

// New returns an authorization handler for the configured issuer.
func New(opts Options) *Handler {
	now := opts.Now
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	randRead := opts.RandRead
	if randRead == nil {
		randRead = rand.Read
	}
	lifetime := opts.AccessTokenLifetime
	if lifetime <= 0 {
		lifetime = defaultAccessTokenLifetime
	}
	idle := opts.RefreshIdleLifetime
	if idle <= 0 {
		idle = defaultRefreshIdleLifetime
	}
	absolute := opts.RefreshAbsoluteLifetime
	if absolute <= 0 {
		absolute = defaultRefreshAbsoluteLifetime
	}
	sessionIdle := opts.SessionIdleLifetime
	if sessionIdle <= 0 {
		sessionIdle = defaultSessionIdleLifetime
	}
	sessionAbsolute := opts.SessionAbsoluteLifetime
	if sessionAbsolute <= 0 {
		sessionAbsolute = defaultSessionAbsoluteLifetime
	}
	issuer := strings.TrimRight(strings.TrimSpace(opts.Issuer), "/")
	audience := strings.TrimSpace(opts.Audience)
	if audience == "" {
		audience = issuer
	}
	proxies, err := limit.ParseProxies(opts.TrustedProxies)
	if err != nil {
		proxies = &limit.Proxies{}
	}
	logf := opts.Log
	if logf == nil {
		logf = func(msg string) { log.Print(msg) }
	}
	allowed := append([]string(nil), opts.AllowedResources...)
	allow := opts.AllowResource
	if allow == nil {
		allow = allowedResourceSet(allowed)
	}
	h := &Handler{
		issuer:                  issuer,
		audience:                audience,
		clients:                 opts.Clients,
		codes:                   opts.Codes,
		tokens:                  opts.Tokens,
		refresh:                 opts.Refresh,
		users:                   opts.Users,
		issueGuard:              opts.IssueGuard,
		keys:                    opts.Keys,
		signer:                  opts.Signer,
		signIn:                  opts.SignIn,
		beginSignIn:             opts.BeginSignIn,
		startConsent:            opts.StartConsent,
		allowResource:           allow,
		allowedResources:        allowed,
		accessTokenLifetime:     lifetime,
		refreshIdleLifetime:     idle,
		refreshAbsoluteLifetime: absolute,
		sessions:                opts.Sessions,
		sessionIdleLifetime:     sessionIdle,
		sessionAbsoluteLifetime: sessionAbsolute,
		onRefreshReuse:          opts.OnRefreshReuse,
		now:                     now,
		randRead:                randRead,
		log:                     logf,
		mux:                     http.NewServeMux(),
	}
	h.authorizeGate = limit.Gate{
		Limiter: limit.NewLimiter(positiveOr(opts.AuthorizeRateLimit, limit.DefaultAuthorizeRate), limit.Window),
		Body:    positive64Or(opts.AuthorizeBodyLimit, limit.DefaultBody),
		Proxies: proxies,
		Now:     h.now,
	}
	h.tokenGate = limit.Gate{
		Limiter: limit.NewLimiter(positiveOr(opts.TokenRateLimit, limit.DefaultTokenRate), limit.Window),
		Body:    positive64Or(opts.TokenBodyLimit, limit.DefaultBody),
		Proxies: proxies,
		Now:     h.now,
	}
	h.revokeGate = limit.Gate{
		Limiter: limit.NewLimiter(positiveOr(opts.RevokeRateLimit, limit.DefaultRevokeRate), limit.Window),
		Body:    positive64Or(opts.RevokeBodyLimit, limit.DefaultBody),
		Proxies: proxies,
		Now:     h.now,
	}
	h.mux.HandleFunc(authorizePath, h.serveAuthorize)
	h.mux.HandleFunc(tokenPath, h.serveToken)
	h.mux.HandleFunc(revokePath, h.serveRevoke)
	h.mux.HandleFunc(logoutPath, h.serveLogout)
	if prefix := issuerPath(h.issuer); prefix != "" {
		h.mux.HandleFunc(prefix+authorizePath, h.serveAuthorize)
		h.mux.HandleFunc(prefix+tokenPath, h.serveToken)
		h.mux.HandleFunc(prefix+revokePath, h.serveRevoke)
		h.mux.HandleFunc(prefix+logoutPath, h.serveLogout)
	}
	return h
}

// ServeHTTP writes an authorization, token, revocation, or logout response, or an error.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.isAuthorizePath(r.URL.Path) && r.Method != http.MethodGet {
		setAuthorizeHeaders(w)
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if h.isTokenPath(r.URL.Path) && r.Method != http.MethodPost {
		setTokenHeaders(w)
		w.Header().Set("Allow", http.MethodPost)
		writeTokenError(w, http.StatusMethodNotAllowed, "invalid_request", false)
		return
	}
	if h.isRevokePath(r.URL.Path) && r.Method != http.MethodPost {
		setTokenHeaders(w)
		w.Header().Set("Allow", http.MethodPost)
		writeTokenError(w, http.StatusMethodNotAllowed, "invalid_request", false)
		return
	}
	if h.isLogoutPath(r.URL.Path) && r.Method != http.MethodGet && r.Method != http.MethodPost {
		setLogoutHeaders(w)
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	h.mux.ServeHTTP(w, r)
}

func (h *Handler) isAuthorizePath(path string) bool {
	if path == authorizePath {
		return true
	}
	prefix := issuerPath(h.issuer)
	return prefix != "" && path == prefix+authorizePath
}

func (h *Handler) isTokenPath(path string) bool {
	if path == tokenPath {
		return true
	}
	prefix := issuerPath(h.issuer)
	return prefix != "" && path == prefix+tokenPath
}

func (h *Handler) isRevokePath(path string) bool {
	if path == revokePath {
		return true
	}
	prefix := issuerPath(h.issuer)
	return prefix != "" && path == prefix+revokePath
}

func (h *Handler) isLogoutPath(path string) bool {
	if path == logoutPath {
		return true
	}
	prefix := issuerPath(h.issuer)
	return prefix != "" && path == prefix+logoutPath
}

func (h *Handler) serveAuthorize(w http.ResponseWriter, r *http.Request) {
	setAuthorizeHeaders(w)
	if !h.allowAuthorize(w, r) {
		return
	}
	query := r.URL.Query()
	clientID := firstQuery(query, "client_id")
	redirectURI := firstQuery(query, "redirect_uri")
	if clients.IsCIMDClientID(clientID) {
		if err := fetch.CheckURL(clientID); err != nil {
			writeErrorPage(w)
			return
		}
		if !isValidRedirectURI(redirectURI) && redirectURI != "" {
			writeErrorPage(w)
			return
		}
	}

	resolved := clients.AuthorizeResult{ErrorPage: true, Status: http.StatusBadRequest}
	if h.clients != nil {
		resolved = h.clients.Authorize(r.Context(), clientID, redirectURI)
	}
	safeRedirect, ok := registeredRedirectTarget(resolved.Client, resolved.RedirectURI)
	if resolved.ErrorPage || resolved.RedirectURI == "" || !ok || !isValidRedirectURI(safeRedirect) {
		writeErrorPage(w)
		return
	}

	state, hasState := queryValue(query, "state")
	if duplicatedOAuthParam(query) {
		h.redirectError(w, safeRedirect, "invalid_request", "the request contains a repeated parameter", state, hasState)
		return
	}

	if !resolved.Client.AllowsGrant("authorization_code") {
		h.redirectError(w, safeRedirect, "unauthorized_client", "the client is not registered for authorization_code", state, hasState)
		return
	}

	responseType, _ := queryValue(query, "response_type")
	if responseType != "code" {
		h.redirectError(w, safeRedirect, "unsupported_response_type", "response_type must be code", state, hasState)
		return
	}
	if mode, hasMode := queryValue(query, "response_mode"); hasMode && mode != "query" {
		h.redirectError(w, safeRedirect, "invalid_request", "response_mode must be query", state, hasState)
		return
	}

	challenge, hasChallenge := queryValue(query, "code_challenge")
	method, hasMethod := queryValue(query, "code_challenge_method")
	if !hasChallenge || challenge == "" || !hasMethod || method != "S256" {
		h.redirectError(w, safeRedirect, "invalid_request", "PKCE S256 is required", state, hasState)
		return
	}
	if !validCodeChallenge(challenge) {
		h.redirectError(w, safeRedirect, "invalid_request", "code_challenge is malformed", state, hasState)
		return
	}

	scope, _ := queryValue(query, "scope")
	scopes := splitScope(scope)
	if unsupportedScope(scopes) {
		h.redirectError(w, safeRedirect, "invalid_scope", "scope is not supported", state, hasState)
		return
	}
	nonce, hasNonce := queryValue(query, "nonce")
	if containsScope(scopes, "openid") && (!hasNonce || nonce == "") {
		h.redirectError(w, safeRedirect, "invalid_request", "nonce is required when scope includes openid", state, hasState)
		return
	}
	if hasNonce && utf8.RuneCountInString(nonce) > maxNonceChars {
		h.redirectError(w, safeRedirect, "invalid_request", "nonce is too long", state, hasState)
		return
	}

	resource, hasResource, ok := h.parseResourceValues(query["resource"])
	if !ok {
		h.log("invalid_target")
		h.redirectError(w, safeRedirect, "invalid_target", "resource is invalid", state, hasState)
		return
	}
	var resources []string
	if hasResource {
		resources = []string{resource}
	}

	pending := PendingAuthorization{
		ClientID:          resolved.Client.ID,
		RedirectURI:       safeRedirect,
		ClientState:       state,
		HasState:          hasState,
		CodeChallenge:     challenge,
		Resources:         resources,
		Scope:             scope,
		Nonce:             nonce,
		Client:            resolved.Client,
		RedirectRequested: redirectURI != "",
	}
	if h.beginSignIn != nil {
		h.beginSignIn(w, r, pending)
		return
	}
	if h.signIn == nil {
		writeErrorPage(w)
		return
	}
	result, err := h.signIn(r.Context(), r)
	if err != nil || strings.TrimSpace(result.Subject) == "" {
		writeErrorPage(w)
		return
	}

	h.CompleteAuthorization(w, r, pending, result.Subject, result.AuthTime)
}

// CompleteAuthorization finishes a pending request after sign-in. A
// pre-approved client receives a code immediately. Any other client is
// sent to the consent step. If consent is not configured, the request
// fails closed and no code is issued.
func (h *Handler) CompleteAuthorization(w http.ResponseWriter, r *http.Request, pending PendingAuthorization, subject string, authTime time.Time) {
	setAuthorizeHeaders(w)
	if strings.TrimSpace(subject) == "" {
		writeErrorPage(w)
		return
	}
	client := pending.Client
	if client.ID == "" {
		client.ID = pending.ClientID
	}
	if !ConsentAllows(client) {
		if h.startConsent == nil {
			writeErrorPage(w)
			return
		}
		h.startConsent(w, r, pending, subject, authTime)
		return
	}
	h.IssueApprovedAuthorization(w, r, pending, subject, authTime)
}

// IssueApprovedAuthorization issues a code for a request that has already
// passed sign-in and, when required, consent.
func (h *Handler) IssueApprovedAuthorization(w http.ResponseWriter, r *http.Request, pending PendingAuthorization, subject string, authTime time.Time) {
	setAuthorizeHeaders(w)
	if strings.TrimSpace(subject) == "" {
		writeErrorPage(w)
		return
	}
	client := pending.Client
	if client.ID == "" {
		client.ID = pending.ClientID
	}
	if authTime.IsZero() {
		authTime = h.now()
	}
	resolved := clients.AuthorizeResult{Client: client, RedirectURI: pending.RedirectURI}
	code, err := h.issueCode(r.Context(), resolved, pending.CodeChallenge, pending.Resources, pending.Scope, pending.Nonce, subject, authTime, pending.RedirectRequested)
	if err != nil {
		writeErrorPage(w)
		return
	}
	h.redirectSuccess(w, pending.RedirectURI, code, pending.ClientState, pending.HasState)
}

// RedirectAuthorizationError ends a pending authorization with an error
// redirect to the client's validated redirect URI.
func (h *Handler) RedirectAuthorizationError(w http.ResponseWriter, pending PendingAuthorization, code, description string) {
	setAuthorizeHeaders(w)
	h.redirectError(w, pending.RedirectURI, code, description, pending.ClientState, pending.HasState)
}

func (h *Handler) issueCode(ctx context.Context, resolved clients.AuthorizeResult, challenge string, resources []string, scope, nonce, subject string, authTime time.Time, redirectRequested bool) (string, error) {
	if h.codes == nil {
		return "", errStoreUnavailable
	}
	now := h.now()
	for attempt := 0; attempt < 5; attempt++ {
		code, err := h.randomCode()
		if err != nil {
			return "", err
		}
		rec := store.AuthorizationCode{
			CodeHash:             HashCode(code),
			ClientID:             resolved.Client.ID,
			RedirectURI:          resolved.RedirectURI,
			CodeChallenge:        challenge,
			Resource:             encodeResources(resources),
			Scope:                scope,
			Nonce:                nonce,
			Subject:              subject,
			IssuedAt:             now,
			ExpiresAt:            now.Add(codeLifetime),
			AuthTime:             authTime,
			RedirectURIRequested: redirectRequested,
		}
		if err := h.codes.InsertAuthorizationCode(ctx, rec); err != nil {
			if uniqueConflict(err) {
				continue
			}
			return "", err
		}
		return code, nil
	}
	return "", errCodeCollision
}

func (h *Handler) randomCode() (string, error) {
	buf := make([]byte, codeBytes)
	if _, err := h.randRead(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func (h *Handler) redirectError(w http.ResponseWriter, redirectURI, code, description, state string, hasState bool) {
	params := url.Values{}
	params.Set("error", code)
	params.Set("error_description", description)
	if hasState {
		params.Set("state", state)
	}
	params.Set("iss", h.issuer)
	writeSafeRedirect(w, redirectURI, params)
}

func (h *Handler) redirectSuccess(w http.ResponseWriter, redirectURI, code, state string, hasState bool) {
	params := url.Values{}
	params.Set("code", code)
	if hasState {
		params.Set("state", state)
	}
	params.Set("iss", h.issuer)
	writeSafeRedirect(w, redirectURI, params)
}

func writeSafeRedirect(w http.ResponseWriter, redirectURI string, params url.Values) {
	if !isValidRedirectURI(redirectURI) {
		writeErrorPage(w)
		return
	}
	target, ok := rebuiltRedirect(redirectURI, params)
	if !ok || !isValidRedirectURI(target) {
		writeErrorPage(w)
		return
	}
	w.Header().Set("Location", target)
	w.WriteHeader(http.StatusFound)
}

func isValidRedirectURI(redirectURI string) bool {
	return clients.ValidateRedirectURI(redirectURI) == nil
}

func rebuiltRedirect(redirectURI string, params url.Values) (string, bool) {
	if err := clients.ValidateRedirectURI(redirectURI); err != nil {
		return "", false
	}
	u, err := url.Parse(redirectURI)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return "", false
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return "", false
	}
	if u.Scheme == "http" && !clients.IsLoopbackHost(u.Hostname()) {
		return "", false
	}
	clean := &url.URL{
		Scheme:   u.Scheme,
		Host:     u.Host,
		Path:     u.Path,
		RawPath:  u.RawPath,
		RawQuery: u.RawQuery,
	}
	return appendQuery(clean.String(), params), true
}

func registeredRedirectTarget(client clients.Client, requested string) (string, bool) {
	if requested == "" {
		return "", false
	}
	for _, registered := range client.RedirectURIs {
		if registered == requested && clients.ValidateRedirectURI(registered) == nil {
			return registered, true
		}
	}
	for _, registered := range client.RedirectURIs {
		if !clients.MatchRedirectURI(registered, requested) {
			continue
		}
		target, ok := loopbackRedirectTarget(registered, requested)
		if ok {
			return target, true
		}
	}
	return "", false
}

func loopbackRedirectTarget(registered, requested string) (string, bool) {
	ru, err := url.Parse(registered)
	if err != nil {
		return "", false
	}
	qu, err := url.Parse(requested)
	if err != nil {
		return "", false
	}
	if ru.Scheme != "http" || qu.Scheme != "http" {
		return "", false
	}
	if !clients.IsLoopbackHost(ru.Hostname()) || ru.Hostname() != qu.Hostname() {
		return "", false
	}
	host := ru.Hostname()
	port := qu.Port()
	if port == "" {
		port = ru.Port()
	}
	if port != "" {
		if ru.Hostname() == "::1" {
			host = "[::1]:" + port
		} else {
			host = ru.Hostname() + ":" + port
		}
	} else if ru.Hostname() == "::1" {
		host = "[::1]"
	}
	out := &url.URL{
		Scheme:   "http",
		Host:     host,
		Path:     ru.Path,
		RawPath:  ru.RawPath,
		RawQuery: ru.RawQuery,
	}
	if err := clients.ValidateRedirectURI(out.String()); err != nil {
		return "", false
	}
	return out.String(), true
}

// HashCode returns the stored hash of an authorization code.
func HashCode(code string) string {
	sum := sha256.Sum256([]byte(code))
	return hex.EncodeToString(sum[:])
}

// Consume looks up a presented code by hash and consumes it once.
func Consume(ctx context.Context, codes CodeStore, code string, now time.Time) (store.AuthorizationCode, error) {
	if codes == nil {
		return store.AuthorizationCode{}, errStoreUnavailable
	}
	return codes.ConsumeAuthorizationCode(ctx, HashCode(code), now)
}

func writeErrorPage(w http.ResponseWriter) {
	setAuthorizeHeaders(w)
	web.WriteAuthorizationError(w, http.StatusBadRequest)
}

func setAuthorizeHeaders(w http.ResponseWriter) {
	web.SetHeaders(w, web.ErrorHeaders())
}

func appendQuery(raw string, params url.Values) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	q := u.Query()
	for key, values := range params {
		if len(values) == 0 {
			continue
		}
		q.Set(key, values[0])
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func firstQuery(query url.Values, key string) string {
	values := query[key]
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

func queryValue(query url.Values, key string) (string, bool) {
	values, ok := query[key]
	if !ok || len(values) == 0 {
		return "", false
	}
	return values[0], true
}

func duplicatedOAuthParam(query url.Values) bool {
	for _, key := range []string{
		"response_type", "client_id", "redirect_uri", "scope", "state",
		"code_challenge", "code_challenge_method", "nonce", "response_mode",
	} {
		if len(query[key]) > 1 {
			return true
		}
	}
	return false
}

func validCodeChallenge(challenge string) bool {
	if len(challenge) != 43 {
		return false
	}
	for i := 0; i < len(challenge); i++ {
		if !pkceBase64URL(challenge[i]) {
			return false
		}
	}
	return true
}

func pkceBase64URL(c byte) bool {
	return c >= 'A' && c <= 'Z' ||
		c >= 'a' && c <= 'z' ||
		c >= '0' && c <= '9' ||
		c == '-' || c == '_'
}

func splitScope(scope string) []string {
	if strings.TrimSpace(scope) == "" {
		return nil
	}
	return strings.Fields(scope)
}

func unsupportedScope(scopes []string) bool {
	for _, scope := range scopes {
		if _, ok := allowedScopes[scope]; !ok {
			return true
		}
	}
	return false
}

func containsScope(scopes []string, want string) bool {
	for _, scope := range scopes {
		if scope == want {
			return true
		}
	}
	return false
}

func (h *Handler) parseResourceValues(values []string) (resource string, present bool, ok bool) {
	if len(values) == 0 {
		return "", false, true
	}
	if len(values) > 1 {
		return "", true, false
	}
	parsed, valid := normalizeResource(values[0])
	if !valid || !h.resourceAllowed(parsed) {
		return "", true, false
	}
	return parsed, true, true
}

func (h *Handler) resourceAllowed(resource string) bool {
	if h.allowResource == nil {
		return false
	}
	return h.allowResource(resource)
}

func (h *Handler) audienceForTokenRequest(stored string, values []string) (string, bool) {
	requested, present, ok := h.parseResourceValues(values)
	if !ok {
		return "", false
	}
	grant := grantResource(stored)
	if grant != "" && !h.resourceAllowed(grant) {
		return "", false
	}
	if present && requested != grant {
		return "", false
	}
	if grant != "" {
		return grant, true
	}
	return h.audience, true
}

func grantResource(stored string) string {
	resources := DecodeResources(stored)
	if len(resources) == 1 {
		return resources[0]
	}
	return ""
}

func allowedResourceSet(allowed []string) AllowResourceFunc {
	set := make(map[string]struct{}, len(allowed))
	for _, item := range allowed {
		set[item] = struct{}{}
	}
	return func(resource string) bool {
		_, ok := set[resource]
		return ok
	}
}

// ValidResource reports whether raw is an absolute resource URI without a
// fragment. Comparison of resources uses the exact request or config string.
func ValidResource(raw string) bool {
	_, ok := normalizeResource(raw)
	return ok
}

func normalizeResource(raw string) (string, bool) {
	if raw == "" || len(raw) > maxResourceBytes || strings.Contains(raw, "#") {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.Host == "" || u.Opaque != "" {
		return "", false
	}
	if u.User != nil || u.Fragment != "" {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
	case "http":
		if !clients.IsLoopbackHost(u.Hostname()) {
			return "", false
		}
	default:
		return "", false
	}
	return raw, true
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

// DecodeResources returns the resource list stored with a code.
func DecodeResources(stored string) []string {
	if strings.TrimSpace(stored) == "" {
		return nil
	}
	var resources []string
	if err := json.Unmarshal([]byte(stored), &resources); err != nil {
		return nil
	}
	return resources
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

func uniqueConflict(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique constraint") ||
		strings.Contains(msg, "duplicate entry") ||
		strings.Contains(msg, "constraint failed")
}

type constError string

func (e constError) Error() string { return string(e) }

const (
	errStoreUnavailable constError = "authorization code store unavailable"
	errCodeCollision    constError = "cannot issue authorization code"
)
