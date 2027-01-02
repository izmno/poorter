package connectors

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/izmno/poorter/internal/clients"
	"github.com/izmno/poorter/internal/consent"
	"github.com/izmno/poorter/internal/oauth"
	"github.com/izmno/poorter/internal/store"

	_ "github.com/go-mysql-org/go-mysql/driver"
	_ "modernc.org/sqlite"
)

const (
	testIssuer    = "https://auth.example.com"
	testClientID  = "web-app"
	testRedirect  = "https://app.example.com/callback"
	testChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
)

type frozenClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *frozenClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *frozenClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type testEnv struct {
	t       *testing.T
	up      *fakeUpstream
	handler http.Handler
	oauth   *oauth.Handler
	conn    *Handler
	store   *store.SQLStore
	clock   *frozenClock
	logs    *bytes.Buffer
}

func startEnv(t *testing.T, driver string) *testEnv {
	t.Helper()
	up, fetcher := startFakeUpstream(t)
	st := migratedStore(t, driver)
	clock := &frozenClock{now: time.Now().UTC()}
	logs := &bytes.Buffer{}
	conn, err := New(Options{
		Issuer: testIssuer,
		Connectors: []Config{{
			Name:         "corp",
			Type:         "oidc",
			Issuer:       up.issuer,
			ClientID:     up.clientID,
			ClientSecret: up.clientSecret,
			Scopes:       []string{"openid", "profile", "email"},
		}},
		States:       st,
		Accounts:     st,
		Sessions:     st,
		SignupPolicy: "open",
		Fetch:        fetcher,
		Now:          clock.Now,
		Log:          log.New(logs, "", 0),
	})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := clients.NewRegistry([]clients.Client{{
		ID:           testClientID,
		RedirectURIs: []string{testRedirect},
	}})
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := clients.NewResolver(clients.ResolverOptions{Static: reg})
	if err != nil {
		t.Fatal(err)
	}
	consentHandler := consent.New(consent.Options{
		Issuer:       testIssuer,
		Requests:     st,
		Sessions:     st,
		Users:        st,
		Clients:      resolver,
		Fingerprints: st,
		Now:          clock.Now,
	})
	oauthHandler := oauth.New(oauth.Options{
		Issuer:             testIssuer,
		Clients:            resolver,
		Codes:              st,
		Sessions:           st,
		BeginSignIn:        conn.BeginSignIn,
		StartConsent:       consentHandler.StartConsent,
		Now:                clock.Now,
		AuthorizeRateLimit: 10000,
	})
	consentHandler.SetFinisher(oauthHandler)
	conn.SetCompleter(oauthHandler)
	mux := http.NewServeMux()
	mux.Handle("/authorize", oauthHandler)
	mux.Handle("/consent", consentHandler)
	mux.Handle("/logout", oauthHandler)
	mux.Handle("/callback/", conn)
	return &testEnv{t: t, up: up, handler: mux, oauth: oauthHandler, conn: conn, store: st, clock: clock, logs: logs}
}

func (e *testEnv) authorize(state string) *httptest.ResponseRecorder {
	e.t.Helper()
	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", testClientID)
	q.Set("redirect_uri", testRedirect)
	q.Set("code_challenge", testChallenge)
	q.Set("code_challenge_method", "S256")
	q.Set("state", state)
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/authorize?"+q.Encode(), nil))
	return rec
}

func (e *testEnv) startSignIn(state string) (upstream url.Values, cookie *http.Cookie, rec *httptest.ResponseRecorder) {
	e.t.Helper()
	rec = e.authorize(state)
	if rec.Code != http.StatusFound {
		e.t.Fatalf("authorize status = %d body %s", rec.Code, rec.Body.String())
	}
	loc := rec.Header().Get("Location")
	if !strings.HasPrefix(loc, e.up.issuer+"/authorize?") {
		e.t.Fatalf("Location = %q", loc)
	}
	upstream = parseQuery(e.t, loc)
	for _, c := range rec.Result().Cookies() {
		if c.Name == cookieName {
			cookie = c
		}
	}
	if cookie == nil {
		e.t.Fatal("missing browser-binding cookie")
	}
	return upstream, cookie, rec
}

func (e *testEnv) callback(connector, query string, cookie *http.Cookie) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/callback/"+connector+"?"+query, nil)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

func TestCONN02ValidAuthorizeStartsUpstreamSignIn(t *testing.T) {
	env := startEnv(t, store.DriverSQLite)
	upstream, cookie, _ := env.startSignIn("xyz")
	if upstream.Get("response_type") != "code" {
		t.Fatalf("response_type = %q", upstream.Get("response_type"))
	}
	if upstream.Get("state") == "" || upstream.Get("nonce") == "" || upstream.Get("code_challenge") == "" {
		t.Fatalf("missing upstream parameters: %v", upstream)
	}
	if upstream.Get("code_challenge_method") != "S256" {
		t.Fatalf("method = %q", upstream.Get("code_challenge_method"))
	}
	if !strings.Contains(upstream.Get("scope"), "openid") {
		t.Fatalf("scope = %q", upstream.Get("scope"))
	}
	if cookie.Name != cookieName || !cookie.Secure || !cookie.HttpOnly || cookie.Path != "/" {
		t.Fatalf("cookie = %+v", cookie)
	}
}

func TestCONN03DiscoveryIssuerMismatch(t *testing.T) {
	env := startEnv(t, store.DriverSQLite)
	env.up.setDiscoveryIssuer("https://other.example.com")
	rec := env.authorize("xyz")
	assertErrorPage(t, rec, http.StatusBadRequest)
	if rec.Header().Get("Location") != "" {
		t.Fatal("issuer mismatch redirected to the upstream")
	}
}

func TestCONN04And05CallbackCompletesWithCode(t *testing.T) {
	for _, driver := range []string{store.DriverSQLite, store.DriverMySQL} {
		t.Run(driver, func(t *testing.T) {
			env := startEnv(t, driver)
			upstream, cookie, _ := env.startSignIn("xyz")
			code := env.up.issueCode(upstream.Get("code_challenge"), upstream.Get("nonce"))
			rec := env.callback("corp", "code="+url.QueryEscape(code)+"&state="+url.QueryEscape(upstream.Get("state")), cookie)
			if rec.Code != http.StatusFound {
				t.Fatalf("callback status = %d body %s", rec.Code, rec.Body.String())
			}
			loc := rec.Header().Get("Location")
			if !strings.HasPrefix(loc, testRedirect+"?") {
				t.Fatalf("Location = %q", loc)
			}
			parsed := parseQuery(t, loc)
			if parsed.Get("code") == "" {
				t.Fatal("missing poorter code")
			}
			if parsed.Get("state") != "xyz" {
				t.Fatalf("state = %q", parsed.Get("state"))
			}
			stored, err := env.store.ListAuthorizationCodes(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(stored) != 1 {
				t.Fatalf("stored = %+v", stored)
			}
			if _, err := env.store.GetUser(context.Background(), stored[0].Subject); err != nil {
				t.Fatalf("code subject %q is not a user id: %v", stored[0].Subject, err)
			}
			ident, err := env.store.LookupIdentity(context.Background(), "corp", env.up.issuer, "u-123")
			if err != nil {
				t.Fatal(err)
			}
			if ident.UserID != stored[0].Subject {
				t.Fatalf("identity user = %q, code subject = %q", ident.UserID, stored[0].Subject)
			}
		})
	}
}

func TestCONN04FinishReturnsVerifiedIdentity(t *testing.T) {
	env := startEnv(t, store.DriverSQLite)
	upstream, cookie, _ := env.startSignIn("xyz")
	code := env.up.issueCode(upstream.Get("code_challenge"), upstream.Get("nonce"))
	states, err := env.store.ListUpstreamStates(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(states) != 1 {
		t.Fatalf("states = %d", len(states))
	}
	identity, err := env.conn.connectors["corp"].Finish(context.Background(), states[0], code)
	if err != nil {
		t.Fatal(err)
	}
	if identity.Issuer != env.up.issuer || identity.Subject != "u-123" {
		t.Fatalf("identity = %+v", identity)
	}
	if identity.Claims["email"] != "user@example.com" {
		t.Fatalf("claims = %v", identity.Claims)
	}
	_ = cookie
}

func TestConnectorSignInStoresUpstreamAuthTime(t *testing.T) {
	env := startEnv(t, store.DriverSQLite)
	authTime := env.clock.Now().Add(-3 * time.Minute).Unix()
	env.up.mu.Lock()
	env.up.authTime = authTime
	env.up.mu.Unlock()
	upstream, cookie, _ := env.startSignIn("xyz")
	code := env.up.issueCode(upstream.Get("code_challenge"), upstream.Get("nonce"))
	rec := env.callback("corp", "code="+url.QueryEscape(code)+"&state="+url.QueryEscape(upstream.Get("state")), cookie)
	if rec.Code != http.StatusFound {
		t.Fatalf("callback status = %d body %s", rec.Code, rec.Body.String())
	}
	stored, err := env.store.ListAuthorizationCodes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != 1 {
		t.Fatalf("stored = %d", len(stored))
	}
	if stored[0].AuthTime.Unix() != authTime {
		t.Fatalf("auth_time = %v, want %d", stored[0].AuthTime, authTime)
	}
	if stored[0].AuthTime.Equal(stored[0].IssuedAt) {
		t.Fatal("auth_time fell back to the code issuance time")
	}
}

func TestConnectorSignInUsesCallbackTimeWithoutAuthTime(t *testing.T) {
	env := startEnv(t, store.DriverSQLite)
	verifiedAt := env.clock.Now()
	upstream, cookie, _ := env.startSignIn("xyz")
	code := env.up.issueCode(upstream.Get("code_challenge"), upstream.Get("nonce"))
	rec := env.callback("corp", "code="+url.QueryEscape(code)+"&state="+url.QueryEscape(upstream.Get("state")), cookie)
	if rec.Code != http.StatusFound {
		t.Fatalf("callback status = %d body %s", rec.Code, rec.Body.String())
	}
	stored, err := env.store.ListAuthorizationCodes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != 1 || stored[0].AuthTime.Unix() != verifiedAt.Unix() {
		t.Fatalf("auth_time = %v, want callback time %v", stored[0].AuthTime, verifiedAt)
	}
	if stored[0].AuthTime.IsZero() {
		t.Fatal("auth_time was empty and would fall back to code issuance")
	}
}

func TestCONN06WrongNonceRefused(t *testing.T) {
	env := startEnv(t, store.DriverSQLite)
	env.up.mu.Lock()
	env.up.tokenNonce = "other-nonce"
	env.up.mu.Unlock()
	assertBadToken(t, env)
}

func TestCONN06WrongSignatureRefused(t *testing.T) {
	env := startEnv(t, store.DriverSQLite)
	env.up.mu.Lock()
	env.up.wrongSig = true
	env.up.mu.Unlock()
	assertBadToken(t, env)
}

func TestCONN06WrongIssuerRefused(t *testing.T) {
	env := startEnv(t, store.DriverSQLite)
	env.up.mu.Lock()
	env.up.tokenIss = "https://other.example.com"
	env.up.mu.Unlock()
	assertBadToken(t, env)
}

func TestCONN06WrongAudienceRefused(t *testing.T) {
	env := startEnv(t, store.DriverSQLite)
	env.up.mu.Lock()
	env.up.tokenAud = "someone-else"
	env.up.mu.Unlock()
	assertBadToken(t, env)
}

func TestCONN06ExpiredTokenRefused(t *testing.T) {
	env := startEnv(t, store.DriverSQLite)
	env.up.mu.Lock()
	env.up.tokenExp = env.clock.Now().Add(-2 * time.Minute)
	env.up.mu.Unlock()
	assertBadToken(t, env)
}

func TestCONN07ExpiredStateRefused(t *testing.T) {
	env := startEnv(t, store.DriverSQLite)
	upstream, cookie, _ := env.startSignIn("xyz")
	env.clock.Advance(11 * time.Minute)
	code := env.up.issueCode(upstream.Get("code_challenge"), upstream.Get("nonce"))
	rec := env.callback("corp", "code="+url.QueryEscape(code)+"&state="+url.QueryEscape(upstream.Get("state")), cookie)
	assertErrorPage(t, rec, http.StatusBadRequest)
}

func TestCONN08CallbackFromAnotherBrowserRefused(t *testing.T) {
	env := startEnv(t, store.DriverSQLite)
	upstream, _, _ := env.startSignIn("xyz")
	code := env.up.issueCode(upstream.Get("code_challenge"), upstream.Get("nonce"))
	rec := env.callback("corp", "code="+url.QueryEscape(code)+"&state="+url.QueryEscape(upstream.Get("state")), nil)
	assertErrorPage(t, rec, http.StatusBadRequest)

	other := &http.Cookie{Name: cookieName, Value: "not-the-browser-nonce"}
	mismatch := env.callback("corp", "code="+url.QueryEscape(code)+"&state="+url.QueryEscape(upstream.Get("state")), other)
	assertErrorPage(t, mismatch, http.StatusBadRequest)
}

func TestCONN09ReplayAndUnknownStateRefused(t *testing.T) {
	env := startEnv(t, store.DriverSQLite)
	upstream, cookie, _ := env.startSignIn("xyz")
	code := env.up.issueCode(upstream.Get("code_challenge"), upstream.Get("nonce"))
	query := "code=" + url.QueryEscape(code) + "&state=" + url.QueryEscape(upstream.Get("state"))
	first := env.callback("corp", query, cookie)
	if first.Code != http.StatusFound {
		t.Fatalf("first callback status = %d", first.Code)
	}
	replay := env.callback("corp", query, cookie)
	assertErrorPage(t, replay, http.StatusBadRequest)

	unknown := env.callback("corp", "code=a&state=missing-state", cookie)
	assertErrorPage(t, unknown, http.StatusBadRequest)
}

func TestCONN09StateForAnotherConnectorRefused(t *testing.T) {
	env := startEnv(t, store.DriverSQLite)
	other, err := newOIDCConnector(Config{
		Name:         "other",
		Type:         "oidc",
		Issuer:       env.up.issuer,
		ClientID:     env.up.clientID,
		ClientSecret: env.up.clientSecret,
		Scopes:       []string{"openid"},
	}, testIssuer, nil, env.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	env.conn.connectors["other"] = other
	upstream, cookie, _ := env.startSignIn("xyz")
	code := env.up.issueCode(upstream.Get("code_challenge"), upstream.Get("nonce"))
	rec := env.callback("other", "code="+url.QueryEscape(code)+"&state="+url.QueryEscape(upstream.Get("state")), cookie)
	assertErrorPage(t, rec, http.StatusBadRequest)
}

func TestCONN10UpstreamAccessDenied(t *testing.T) {
	env := startEnv(t, store.DriverSQLite)
	upstream, cookie, _ := env.startSignIn("xyz")
	rec := env.callback("corp", "error=access_denied&state="+url.QueryEscape(upstream.Get("state")), cookie)
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
	}
	parsed := parseQuery(t, rec.Header().Get("Location"))
	if parsed.Get("error") != "access_denied" || parsed.Get("state") != "xyz" {
		t.Fatalf("Location = %q", rec.Header().Get("Location"))
	}
}

func TestCONN10OtherUpstreamError(t *testing.T) {
	env := startEnv(t, store.DriverSQLite)
	upstream, cookie, _ := env.startSignIn("xyz")
	rec := env.callback("corp", "error=login_required&state="+url.QueryEscape(upstream.Get("state")), cookie)
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d", rec.Code)
	}
	parsed := parseQuery(t, rec.Header().Get("Location"))
	if parsed.Get("error") != "server_error" || parsed.Get("state") != "xyz" {
		t.Fatalf("Location = %q", rec.Header().Get("Location"))
	}
}

func TestCONN11UnknownConnector(t *testing.T) {
	env := startEnv(t, store.DriverSQLite)
	rec := env.callback("none", "code=a&state=b", nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
	if rec.Header().Get("Location") != "" {
		t.Fatal("unknown connector redirected")
	}
}

func TestCONN12NoUpstreamTokensInLogs(t *testing.T) {
	env := startEnv(t, store.DriverSQLite)
	upstream, cookie, recStart := env.startSignIn("xyz")
	code := env.up.issueCode(upstream.Get("code_challenge"), upstream.Get("nonce"))
	rec := env.callback("corp", "code="+url.QueryEscape(code)+"&state="+url.QueryEscape(upstream.Get("state")), cookie)
	if rec.Code != http.StatusFound {
		t.Fatalf("callback status = %d", rec.Code)
	}
	haystack := env.logs.String() + recStart.Body.String() + rec.Body.String() + rec.Header().Get("Location") + recStart.Header().Get("Location")
	env.up.mu.Lock()
	secrets := []string{env.up.lastAccess, env.up.lastIDToken, env.up.lastCode, env.up.clientSecret}
	env.up.mu.Unlock()
	for _, secret := range secrets {
		if secret != "" && strings.Contains(haystack, secret) {
			t.Fatalf("secret appeared in logs, pages, or generated URLs")
		}
	}
}

func TestCONN13AuthorizeValidationUnchanged(t *testing.T) {
	env := startEnv(t, store.DriverSQLite)
	rec := httptest.NewRecorder()
	env.handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/authorize?response_type=code&client_id=ghost&redirect_uri="+url.QueryEscape(testRedirect)+"&code_challenge="+testChallenge+"&code_challenge_method=S256", nil))
	assertErrorPage(t, rec, http.StatusBadRequest)

	plain := httptest.NewRecorder()
	env.handler.ServeHTTP(plain, httptest.NewRequest(http.MethodGet, "/authorize?response_type=code&client_id="+testClientID+"&redirect_uri="+url.QueryEscape(testRedirect)+"&code_challenge="+testChallenge+"&code_challenge_method=plain&state=xyz", nil))
	if plain.Code != http.StatusFound {
		t.Fatalf("plain PKCE status = %d", plain.Code)
	}
	if parseQuery(t, plain.Header().Get("Location")).Get("error") != "invalid_request" {
		t.Fatalf("Location = %q", plain.Header().Get("Location"))
	}
}

func TestConcurrentCallbacksCompleteOnce(t *testing.T) {
	env := startEnv(t, store.DriverSQLite)
	upstream, cookie, _ := env.startSignIn("xyz")
	code := env.up.issueCode(upstream.Get("code_challenge"), upstream.Get("nonce"))
	query := "code=" + url.QueryEscape(code) + "&state=" + url.QueryEscape(upstream.Get("state"))
	var wg sync.WaitGroup
	results := make(chan int, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- env.callback("corp", query, cookie).Code
		}()
	}
	wg.Wait()
	close(results)
	success := 0
	for status := range results {
		if status == http.StatusFound {
			success++
		}
	}
	if success != 1 {
		t.Fatalf("successful callbacks = %d, want 1", success)
	}
}

func TestUpstreamStateHashedAndSingleUse(t *testing.T) {
	env := startEnv(t, store.DriverSQLite)
	upstream, _, _ := env.startSignIn("xyz")
	states, err := env.store.ListUpstreamStates(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(states) != 1 {
		t.Fatalf("states = %d", len(states))
	}
	if states[0].StateHash == upstream.Get("state") {
		t.Fatal("plaintext upstream state was stored")
	}
}

func assertBadToken(t *testing.T, env *testEnv) {
	t.Helper()
	upstream, cookie, _ := env.startSignIn("xyz")
	code := env.up.issueCode(upstream.Get("code_challenge"), upstream.Get("nonce"))
	rec := env.callback("corp", "code="+url.QueryEscape(code)+"&state="+url.QueryEscape(upstream.Get("state")), cookie)
	assertErrorPage(t, rec, http.StatusBadRequest)
	if strings.Contains(rec.Header().Get("Location"), "code=") {
		t.Fatal("invalid token issued a client redirect with a code")
	}
	stored, err := env.store.ListAuthorizationCodes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != 0 {
		t.Fatal("invalid token issued a poorter code")
	}
}

func assertErrorPage(t *testing.T, rec *httptest.ResponseRecorder, status int) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status = %d, want %d body %s", rec.Code, status, rec.Body.String())
	}
	if rec.Header().Get("Location") != "" {
		t.Fatalf("error page redirected to %q", rec.Header().Get("Location"))
	}
}

func migratedStore(t *testing.T, driver string) *store.SQLStore {
	t.Helper()
	dsn := filepath.Join(t.TempDir(), "connectors.db")
	if driver == store.DriverMySQL {
		dsn = newMySQLDatabase(t)
	}
	st, err := store.Open(context.Background(), driver, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	return st
}

func TestConsentGateStaticClientGetsCode(t *testing.T) {
	env := startEnv(t, store.DriverSQLite)
	upstream, cookie, start := env.startSignIn("xyz")
	if start.Code != http.StatusFound || !strings.HasPrefix(start.Header().Get("Location"), env.up.issuer+"/authorize?") {
		t.Fatalf("static client did not start upstream sign-in: %d %q", start.Code, start.Header().Get("Location"))
	}
	code := env.up.issueCode(upstream.Get("code_challenge"), upstream.Get("nonce"))
	rec := env.callback("corp", "code="+url.QueryEscape(code)+"&state="+url.QueryEscape(upstream.Get("state")), cookie)
	if rec.Code != http.StatusFound {
		t.Fatalf("callback status = %d body %s", rec.Code, rec.Body.String())
	}
	if parseQuery(t, rec.Header().Get("Location")).Get("code") == "" {
		t.Fatal("pre-approved client did not receive a code")
	}
}

func TestConsentGateCIMDClientStartsSignIn(t *testing.T) {
	env := startEnv(t, store.DriverSQLite)
	cimdID := "https://client.example.com/oauth.json"
	env.handler = consentMux(t, env, clients.Client{
		ID:           cimdID,
		Name:         "Example MCP",
		RedirectURIs: []string{testRedirect},
		CIMD:         true,
		PreApproved:  false,
	})
	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", cimdID)
	q.Set("redirect_uri", testRedirect)
	q.Set("code_challenge", testChallenge)
	q.Set("code_challenge_method", "S256")
	q.Set("state", "xyz")
	rec := httptest.NewRecorder()
	env.handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/authorize?"+q.Encode(), nil))
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
	}
	loc := rec.Header().Get("Location")
	if !strings.HasPrefix(loc, env.up.issuer+"/authorize?") {
		t.Fatalf("CIMD client was not sent upstream: %q", loc)
	}
	stored, err := env.store.ListAuthorizationCodes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != 0 {
		t.Fatal("CIMD client stored an authorization code before consent")
	}
}

func TestCONS02SignInShowsConsentPage(t *testing.T) {
	for _, driver := range []string{store.DriverSQLite, store.DriverMySQL} {
		t.Run(driver, func(t *testing.T) {
			env := startEnv(t, driver)
			cimdID := "https://client.example.com/oauth.json"
			env.handler = consentMux(t, env, clients.Client{
				ID:           cimdID,
				Name:         "Example MCP",
				RedirectURIs: []string{testRedirect},
				CIMD:         true,
				PreApproved:  false,
			})
			q := url.Values{}
			q.Set("response_type", "code")
			q.Set("client_id", cimdID)
			q.Set("redirect_uri", testRedirect)
			q.Set("code_challenge", testChallenge)
			q.Set("code_challenge_method", "S256")
			q.Set("state", "xyz")
			start := httptest.NewRecorder()
			env.handler.ServeHTTP(start, httptest.NewRequest(http.MethodGet, "/authorize?"+q.Encode(), nil))
			if start.Code != http.StatusFound {
				t.Fatalf("authorize status = %d body %s", start.Code, start.Body.String())
			}
			upstream := parseQuery(t, start.Header().Get("Location"))
			var bind *http.Cookie
			for _, c := range start.Result().Cookies() {
				if c.Name == cookieName {
					bind = c
				}
			}
			if bind == nil {
				t.Fatal("missing browser-binding cookie")
			}
			code := env.up.issueCode(upstream.Get("code_challenge"), upstream.Get("nonce"))
			rec := env.callback("corp", "code="+url.QueryEscape(code)+"&state="+url.QueryEscape(upstream.Get("state")), bind)
			if rec.Code != http.StatusOK {
				t.Fatalf("callback status = %d body %s", rec.Code, rec.Body.String())
			}
			if rec.Header().Get("Location") != "" {
				t.Fatalf("consent redirected to %q", rec.Header().Get("Location"))
			}
			if !strings.Contains(rec.Body.String(), "Example MCP") {
				t.Fatalf("consent page missing client name: %s", rec.Body.String())
			}
			stored, err := env.store.ListAuthorizationCodes(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(stored) != 0 {
				t.Fatal("code issued before consent")
			}
		})
	}
}

func TestEmailSubjectRequiresVerifiedEmail(t *testing.T) {
	env := startEnv(t, store.DriverSQLite)
	conn, err := newOIDCConnector(Config{
		Name:         "corp",
		Type:         "oidc",
		Issuer:       env.up.issuer,
		ClientID:     env.up.clientID,
		ClientSecret: env.up.clientSecret,
		Scopes:       []string{"openid", "email"},
		SubjectClaim: "email",
		EmailClaim:   "email",
	}, testIssuer, env.conn.connectors["corp"].(*oidcConnector).fetch, env.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	env.conn.connectors["corp"] = conn
	env.up.mu.Lock()
	env.up.emailVerified = false
	env.up.mu.Unlock()
	upstream, cookie, _ := env.startSignIn("xyz")
	code := env.up.issueCode(upstream.Get("code_challenge"), upstream.Get("nonce"))
	rec := env.callback("corp", "code="+url.QueryEscape(code)+"&state="+url.QueryEscape(upstream.Get("state")), cookie)
	assertErrorPage(t, rec, http.StatusBadRequest)
}

func TestCallbackIssMismatchRefused(t *testing.T) {
	env := startEnv(t, store.DriverSQLite)
	upstream, cookie, _ := env.startSignIn("xyz")
	code := env.up.issueCode(upstream.Get("code_challenge"), upstream.Get("nonce"))
	rec := env.callback("corp", "code="+url.QueryEscape(code)+"&state="+url.QueryEscape(upstream.Get("state"))+"&iss="+url.QueryEscape("https://other.example.com"), cookie)
	assertErrorPage(t, rec, http.StatusBadRequest)
}

func TestCallbackIssRequiredWhenDiscoverySaysSo(t *testing.T) {
	env := startEnv(t, store.DriverSQLite)
	env.up.mu.Lock()
	env.up.issRequired = true
	env.up.mu.Unlock()
	upstream, cookie, _ := env.startSignIn("xyz")
	code := env.up.issueCode(upstream.Get("code_challenge"), upstream.Get("nonce"))
	missing := env.callback("corp", "code="+url.QueryEscape(code)+"&state="+url.QueryEscape(upstream.Get("state")), cookie)
	assertErrorPage(t, missing, http.StatusBadRequest)

	env2 := startEnv(t, store.DriverSQLite)
	env2.up.mu.Lock()
	env2.up.issRequired = true
	env2.up.mu.Unlock()
	upstream2, cookie2, _ := env2.startSignIn("xyz")
	code2 := env2.up.issueCode(upstream2.Get("code_challenge"), upstream2.Get("nonce"))
	ok := env2.callback("corp", "code="+url.QueryEscape(code2)+"&state="+url.QueryEscape(upstream2.Get("state"))+"&iss="+url.QueryEscape(env2.up.issuer), cookie2)
	if ok.Code != http.StatusFound {
		t.Fatalf("matching iss status = %d body %s", ok.Code, ok.Body.String())
	}
}

func TestMultiAudienceRequiresAzp(t *testing.T) {
	env := startEnv(t, store.DriverSQLite)
	env.up.mu.Lock()
	env.up.multiAud = true
	env.up.mu.Unlock()
	assertBadToken(t, env)

	env2 := startEnv(t, store.DriverSQLite)
	env2.up.mu.Lock()
	env2.up.multiAud = true
	env2.up.tokenAzp = env2.up.clientID
	env2.up.mu.Unlock()
	upstream, cookie, _ := env2.startSignIn("xyz")
	code := env2.up.issueCode(upstream.Get("code_challenge"), upstream.Get("nonce"))
	rec := env2.callback("corp", "code="+url.QueryEscape(code)+"&state="+url.QueryEscape(upstream.Get("state")), cookie)
	if rec.Code != http.StatusFound {
		t.Fatalf("azp match status = %d body %s", rec.Code, rec.Body.String())
	}
}

type fixedResolver struct {
	client clients.Client
}

func (f fixedResolver) Resolve(_ context.Context, clientID string) (clients.Client, error) {
	if clientID != f.client.ID {
		return clients.Client{}, fmt.Errorf("unknown client")
	}
	return f.client, nil
}

func (f fixedResolver) Authorize(_ context.Context, clientID, redirectURI string) clients.AuthorizeResult {
	if clientID != f.client.ID {
		return clients.AuthorizeResult{ErrorPage: true, Status: http.StatusBadRequest}
	}
	if redirectURI == "" && len(f.client.RedirectURIs) == 1 {
		redirectURI = f.client.RedirectURIs[0]
	}
	if redirectURI != f.client.RedirectURIs[0] {
		return clients.AuthorizeResult{ErrorPage: true, Status: http.StatusBadRequest}
	}
	return clients.AuthorizeResult{Client: f.client, RedirectURI: redirectURI}
}

func consentMux(t *testing.T, env *testEnv, client clients.Client) http.Handler {
	t.Helper()
	resolver := fixedResolver{client: client}
	consentHandler := consent.New(consent.Options{
		Issuer:       testIssuer,
		Requests:     env.store,
		Sessions:     env.store,
		Users:        env.store,
		Clients:      resolver,
		Fingerprints: env.store,
		Now:          env.clock.Now,
	})
	oauthHandler := oauth.New(oauth.Options{
		Issuer:             testIssuer,
		Clients:            resolver,
		Codes:              env.store,
		Sessions:           env.store,
		BeginSignIn:        env.conn.BeginSignIn,
		StartConsent:       consentHandler.StartConsent,
		Now:                env.clock.Now,
		AuthorizeRateLimit: 10000,
	})
	consentHandler.SetFinisher(oauthHandler)
	env.conn.SetCompleter(oauthHandler)
	mux := http.NewServeMux()
	mux.Handle("/authorize", oauthHandler)
	mux.Handle("/consent", consentHandler)
	mux.Handle("/logout", oauthHandler)
	mux.Handle("/callback/", env.conn)
	return mux
}

func newMySQLDatabase(t *testing.T) string {
	t.Helper()
	adminDSN := os.Getenv("POORTER_TEST_MYSQL_DSN")
	if adminDSN == "" {
		adminDSN = "root:poorter@tcp(127.0.0.1:3306)/"
	}
	admin, err := sql.Open("mysql", adminDSN)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := admin.PingContext(ctx); err != nil {
		_ = admin.Close()
		if os.Getenv("CI") != "" {
			t.Fatalf("MySQL is required in CI: %v", err)
		}
		t.Skip("MySQL is not available")
	}
	name := fmt.Sprintf("poorter_conn_%d", time.Now().UnixNano())
	if _, err := admin.Exec("CREATE DATABASE `" + name + "`"); err != nil {
		_ = admin.Close()
		t.Fatalf("create database: %v", err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec("DROP DATABASE IF EXISTS `" + name + "`")
		_ = admin.Close()
	})
	if strings.HasSuffix(adminDSN, "/") {
		return adminDSN + name
	}
	return strings.TrimRight(adminDSN, "/") + "/" + name
}
