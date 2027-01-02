package consent

import (
	"context"
	"database/sql"
	"fmt"
	"html"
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
	"github.com/izmno/poorter/internal/limit"
	"github.com/izmno/poorter/internal/oauth"
	"github.com/izmno/poorter/internal/store"

	_ "github.com/go-mysql-org/go-mysql/driver"
	_ "modernc.org/sqlite"
)

const (
	testIssuer    = "https://auth.example.com"
	testClientID  = "example-mcp"
	testClient    = "Example MCP"
	testRedirect  = "https://app.example.com/callback"
	testChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	testResource  = "https://mcp.example.com/mcp"
	testScope     = "openid profile"
	staticClient  = "web-app"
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
	handler http.Handler
	oauth   *oauth.Handler
	consent *Handler
	store   *store.SQLStore
	clock   *frozenClock
	user    store.User
	session string
	logs    []string
	mu      sync.Mutex
}

type staticResolver struct {
	client clients.Client
}

func (s staticResolver) Resolve(_ context.Context, clientID string) (clients.Client, error) {
	if clientID != s.client.ID {
		return clients.Client{}, fmt.Errorf("unknown client")
	}
	return s.client, nil
}

func (s staticResolver) Authorize(_ context.Context, clientID, redirectURI string) clients.AuthorizeResult {
	if clientID != s.client.ID {
		return clients.AuthorizeResult{ErrorPage: true, Status: http.StatusBadRequest}
	}
	if redirectURI == "" {
		redirectURI = s.client.RedirectURIs[0]
	}
	if !s.client.AllowsRedirectURI(redirectURI) {
		return clients.AuthorizeResult{ErrorPage: true, Status: http.StatusBadRequest}
	}
	return clients.AuthorizeResult{Client: s.client, RedirectURI: redirectURI}
}

func startEnv(t *testing.T, driver string, client clients.Client) *testEnv {
	t.Helper()
	st := migratedStore(t, driver)
	clock := &frozenClock{now: time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)}
	user, err := st.CreateOperatorUser(context.Background(), "user@example.com", clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	sessionID := "session-id-with-enough-entropy-value"
	if err := st.InsertSession(context.Background(), store.Session{
		SessionHash: store.HashSessionID(sessionID),
		UserID:      user.ID,
		CreatedAt:   clock.Now(),
		LastUsedAt:  clock.Now(),
		AuthTime:    clock.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	env := &testEnv{t: t, store: st, clock: clock, user: user, session: sessionID}
	return startEnvResolver(t, env, staticResolver{client: client})
}

type clientResolver interface {
	Resolve(context.Context, string) (clients.Client, error)
	Authorize(context.Context, string, string) clients.AuthorizeResult
}

func startEnvResolver(t *testing.T, env *testEnv, resolver clientResolver) *testEnv {
	t.Helper()
	consentHandler := New(Options{
		Issuer:       testIssuer,
		Requests:     env.store,
		Sessions:     env.store,
		Users:        env.store,
		Clients:      resolver,
		Fingerprints: env.store,
		Now:          env.clock.Now,
		Log: func(msg string) {
			env.mu.Lock()
			env.logs = append(env.logs, msg)
			env.mu.Unlock()
		},
	})
	oauthHandler := oauth.New(oauth.Options{
		Issuer:             testIssuer,
		AllowedResources:   []string{testResource},
		Clients:            resolver,
		Codes:              env.store,
		StartConsent:       consentHandler.StartConsent,
		Now:                env.clock.Now,
		AuthorizeRateLimit: 10000,
		SignIn: func(context.Context, *http.Request) (oauth.SignInResult, error) {
			return oauth.SignInResult{Subject: env.user.ID, AuthTime: env.clock.Now()}, nil
		},
	})
	consentHandler.SetFinisher(oauthHandler)
	mux := http.NewServeMux()
	mux.Handle("/authorize", oauthHandler)
	mux.Handle("/consent", consentHandler)
	env.handler = mux
	env.oauth = oauthHandler
	env.consent = consentHandler
	return env
}

func otherClient() clients.Client {
	return clients.Client{
		ID:           testClientID,
		Name:         testClient,
		RedirectURIs: []string{testRedirect},
		PreApproved:  false,
	}
}

func preapprovedClient() clients.Client {
	return clients.Client{
		ID:           staticClient,
		Name:         "Web App",
		RedirectURIs: []string{testRedirect},
		PreApproved:  true,
	}
}

func (e *testEnv) authorize(clientID, state string) *httptest.ResponseRecorder {
	e.t.Helper()
	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", clientID)
	q.Set("redirect_uri", testRedirect)
	q.Set("code_challenge", testChallenge)
	q.Set("code_challenge_method", "S256")
	q.Set("scope", testScope)
	q.Set("nonce", "n-1")
	q.Set("resource", testResource)
	q.Set("state", state)
	req := httptest.NewRequest(http.MethodGet, "/authorize?"+q.Encode(), nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: e.session})
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

func (e *testEnv) complete(client clients.Client, state string) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.completeURI(client, testRedirect, state)
}

func (e *testEnv) completeURI(client clients.Client, redirectURI, state string) *httptest.ResponseRecorder {
	e.t.Helper()
	pending := oauth.PendingAuthorization{
		ClientID:          client.ID,
		RedirectURI:       redirectURI,
		ClientState:       state,
		HasState:          true,
		CodeChallenge:     testChallenge,
		Resources:         []string{testResource},
		Scope:             testScope,
		Nonce:             "n-1",
		Client:            client,
		RedirectRequested: true,
	}
	req := httptest.NewRequest(http.MethodGet, "/authorize", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: e.session})
	rec := httptest.NewRecorder()
	e.oauth.CompleteAuthorization(rec, req, pending, e.user.ID, e.clock.Now())
	return rec
}

func parseConsentForm(t *testing.T, body string) url.Values {
	t.Helper()
	form := url.Values{}
	for _, key := range []string{"consent_request", "csrf_token", "client_id", "redirect_uri", "scope", "resource", "code_challenge"} {
		form.Set(key, hiddenValue(t, body, key))
	}
	return form
}

func hiddenValue(t *testing.T, body, name string) string {
	t.Helper()
	needle := `name="` + name + `" value="`
	i := strings.Index(body, needle)
	if i < 0 {
		t.Fatalf("missing hidden field %s in %s", name, body)
	}
	rest := body[i+len(needle):]
	j := strings.Index(rest, `"`)
	if j < 0 {
		t.Fatalf("unterminated hidden field %s", name)
	}
	return html.UnescapeString(rest[:j])
}

func (e *testEnv) postConsent(form url.Values, cookie *http.Cookie, origin string) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/consent", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if cookie != nil {
		req.AddCookie(cookie)
	} else {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: e.session})
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

func TestCONS01StaticClientSkipsConsent(t *testing.T) {
	for _, driver := range []string{store.DriverSQLite, store.DriverMySQL} {
		t.Run(driver, func(t *testing.T) {
			env := startEnv(t, driver, preapprovedClient())
			rec := env.authorize(staticClient, "xyz")
			if rec.Code != http.StatusFound {
				t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
			}
			loc := rec.Header().Get("Location")
			parsed := parseQuery(t, loc)
			if parsed.Get("code") == "" {
				t.Fatalf("missing code in %q", loc)
			}
			if strings.Contains(rec.Body.String(), "Approve") {
				t.Fatal("static client was shown a consent page")
			}
		})
	}
}

func TestCONS02OtherClientSeesConsent(t *testing.T) {
	for _, driver := range []string{store.DriverSQLite, store.DriverMySQL} {
		t.Run(driver, func(t *testing.T) {
			env := startEnv(t, driver, otherClient())
			rec := env.complete(otherClient(), "xyz")
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
			}
			if rec.Header().Get("Location") != "" {
				t.Fatalf("consent page redirected to %q", rec.Header().Get("Location"))
			}
			if !strings.Contains(rec.Body.String(), `action="/consent"`) {
				t.Fatalf("consent form missing: %s", rec.Body.String())
			}
			codes, err := env.store.ListAuthorizationCodes(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(codes) != 0 {
				t.Fatal("code issued before consent")
			}
		})
	}
}

func TestCONS03ConsentPageShowsNameScopeAndResource(t *testing.T) {
	env := startEnv(t, store.DriverSQLite, otherClient())
	rec := env.complete(otherClient(), "xyz")
	body := rec.Body.String()
	for _, want := range []string{testClient, "openid", "profile", testResource} {
		if !strings.Contains(body, want) {
			t.Fatalf("consent page missing %q: %s", want, body)
		}
	}
}

func TestCONS03ConsentPageEscapesClientControlledText(t *testing.T) {
	client := otherClient()
	client.Name = `<script>alert(1)</script>`
	env := startEnv(t, store.DriverSQLite, client)
	rec := env.complete(client, "xyz")
	body := rec.Body.String()
	if strings.Contains(body, "<script>alert(1)</script>") {
		t.Fatal("client name was not escaped")
	}
	if !strings.Contains(body, html.EscapeString(client.Name)) {
		t.Fatalf("escaped name missing: %s", body)
	}
}

func TestCONS04ApproveIssuesCode(t *testing.T) {
	for _, driver := range []string{store.DriverSQLite, store.DriverMySQL} {
		t.Run(driver, func(t *testing.T) {
			env := startEnv(t, driver, otherClient())
			page := env.complete(otherClient(), "xyz")
			form := parseConsentForm(t, page.Body.String())
			form.Set("decision", "approve")
			rec := env.postConsent(form, nil, testIssuer)
			if rec.Code != http.StatusFound {
				t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
			}
			parsed := parseQuery(t, rec.Header().Get("Location"))
			if parsed.Get("code") == "" {
				t.Fatal("approve did not issue a code")
			}
			if parsed.Get("state") != "xyz" {
				t.Fatalf("state = %q", parsed.Get("state"))
			}
			if parsed.Get("iss") != testIssuer {
				t.Fatalf("iss = %q", parsed.Get("iss"))
			}
		})
	}
}

func TestCONS05DenyReturnsAccessDenied(t *testing.T) {
	for _, driver := range []string{store.DriverSQLite, store.DriverMySQL} {
		t.Run(driver, func(t *testing.T) {
			env := startEnv(t, driver, otherClient())
			page := env.complete(otherClient(), "xyz")
			form := parseConsentForm(t, page.Body.String())
			form.Set("decision", "deny")
			rec := env.postConsent(form, nil, testIssuer)
			if rec.Code != http.StatusFound {
				t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
			}
			loc := rec.Header().Get("Location")
			parsed := parseQuery(t, loc)
			if parsed.Get("error") != "access_denied" {
				t.Fatalf("error = %q", parsed.Get("error"))
			}
			if parsed.Get("state") != "xyz" {
				t.Fatalf("state = %q", parsed.Get("state"))
			}
			if parsed.Get("iss") != testIssuer {
				t.Fatalf("iss = %q", parsed.Get("iss"))
			}
			if parsed.Get("code") != "" {
				t.Fatal("deny issued a code")
			}
			codes, err := env.store.ListAuthorizationCodes(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(codes) != 0 {
				t.Fatal("deny stored a code")
			}
			joined := strings.Join(env.logs, "\n") + rec.Body.String() + loc
			if strings.Contains(joined, form.Get("csrf_token")) {
				t.Fatal("CSRF token appeared in logs or the denial response")
			}
		})
	}
}

func TestCONS06MissingOrWrongCSRFRefused(t *testing.T) {
	for _, driver := range []string{store.DriverSQLite, store.DriverMySQL} {
		t.Run(driver, func(t *testing.T) {
			env := startEnv(t, driver, otherClient())
			page := env.complete(otherClient(), "xyz")
			form := parseConsentForm(t, page.Body.String())
			form.Set("decision", "approve")
			form.Set("csrf_token", "wrong")
			rec := env.postConsent(form, nil, testIssuer)
			assertConsentError(t, rec)

			form.Del("csrf_token")
			missing := env.postConsent(form, nil, testIssuer)
			assertConsentError(t, missing)
		})
	}
}

func TestCONS06CSRFBoundToSession(t *testing.T) {
	env := startEnv(t, store.DriverSQLite, otherClient())
	page := env.complete(otherClient(), "xyz")
	form := parseConsentForm(t, page.Body.String())
	form.Set("decision", "approve")
	otherID := "other-session-id-with-entropy"
	if err := env.store.InsertSession(context.Background(), store.Session{
		SessionHash: store.HashSessionID(otherID),
		UserID:      env.user.ID,
		CreatedAt:   env.clock.Now(),
		LastUsedAt:  env.clock.Now(),
		AuthTime:    env.clock.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	rec := env.postConsent(form, &http.Cookie{Name: sessionCookie, Value: otherID}, testIssuer)
	assertConsentError(t, rec)
}

func TestCONS07DecidedRequestRefused(t *testing.T) {
	for _, driver := range []string{store.DriverSQLite, store.DriverMySQL} {
		t.Run(driver, func(t *testing.T) {
			env := startEnv(t, driver, otherClient())
			page := env.complete(otherClient(), "xyz")
			form := parseConsentForm(t, page.Body.String())
			form.Set("decision", "approve")
			first := env.postConsent(form, nil, testIssuer)
			if first.Code != http.StatusFound {
				t.Fatalf("first status = %d", first.Code)
			}
			second := env.postConsent(form, nil, testIssuer)
			assertConsentError(t, second)
			codes, err := env.store.ListAuthorizationCodes(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(codes) != 1 {
				t.Fatalf("codes = %d, want 1", len(codes))
			}
		})
	}
}

func TestCONS08UnknownOrExpiredRequest(t *testing.T) {
	for _, driver := range []string{store.DriverSQLite, store.DriverMySQL} {
		t.Run(driver, func(t *testing.T) {
			env := startEnv(t, driver, otherClient())
			unknown := url.Values{}
			unknown.Set("consent_request", "unknown")
			unknown.Set("csrf_token", "token")
			unknown.Set("decision", "approve")
			assertConsentError(t, env.postConsent(unknown, nil, testIssuer))

			page := env.complete(otherClient(), "xyz")
			form := parseConsentForm(t, page.Body.String())
			form.Set("decision", "approve")
			env.clock.Advance(10*time.Minute + time.Second)
			assertConsentError(t, env.postConsent(form, nil, testIssuer))
		})
	}
}

func TestCONS09ConsentNotRemembered(t *testing.T) {
	for _, driver := range []string{store.DriverSQLite, store.DriverMySQL} {
		t.Run(driver, func(t *testing.T) {
			env := startEnv(t, driver, otherClient())
			page := env.complete(otherClient(), "xyz")
			form := parseConsentForm(t, page.Body.String())
			form.Set("decision", "approve")
			if rec := env.postConsent(form, nil, testIssuer); rec.Code != http.StatusFound {
				t.Fatalf("approve status = %d", rec.Code)
			}
			env.clock.Advance(time.Minute)
			again := env.complete(otherClient(), "again")
			if again.Code != http.StatusOK {
				t.Fatalf("second consent status = %d body %s", again.Code, again.Body.String())
			}
			if parseQuerySafe(again.Header().Get("Location")).Get("code") != "" {
				t.Fatal("remembered consent issued a code")
			}
		})
	}
}

func TestCONS10GetDecisionRefused(t *testing.T) {
	env := startEnv(t, store.DriverSQLite, otherClient())
	page := env.complete(otherClient(), "xyz")
	form := parseConsentForm(t, page.Body.String())
	form.Set("decision", "approve")
	req := httptest.NewRequest(http.MethodGet, "/consent?"+form.Encode(), nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: env.session})
	rec := httptest.NewRecorder()
	env.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", rec.Code)
	}
	if rec.Header().Get("Location") != "" {
		t.Fatal("GET decision redirected")
	}
	codes, err := env.store.ListAuthorizationCodes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(codes) != 0 {
		t.Fatal("GET decision issued a code")
	}
}

func TestCONS11StaticClientSignInUnchanged(t *testing.T) {
	env := startEnv(t, store.DriverSQLite, preapprovedClient())
	rec := env.authorize(staticClient, "xyz")
	if rec.Code != http.StatusFound || parseQuery(t, rec.Header().Get("Location")).Get("code") == "" {
		t.Fatalf("static client sign-in changed: %d %q", rec.Code, rec.Header().Get("Location"))
	}
}

const (
	cimdClientID     = "https://client.example.com/oauth.json"
	cimdLoopbackURI  = "http://127.0.0.1:51234/callback"
	registeredID     = "dcr-7f3a"
	registeredRedir  = "https://app.example.com/cb"
	selfAssertedNote = "self-asserted"
)

func cimdClient(name string, redirects ...string) clients.Client {
	if len(redirects) == 0 {
		redirects = []string{cimdLoopbackURI}
	}
	return clients.Client{
		ID:           cimdClientID,
		Name:         name,
		RedirectURIs: redirects,
		CIMD:         true,
		PreApproved:  false,
	}
}

func registeredClient() clients.Client {
	return clients.Client{
		ID:           registeredID,
		Name:         "Registered App",
		RedirectURIs: []string{registeredRedir},
		PreApproved:  false,
	}
}

type mutableResolver struct {
	mu     sync.Mutex
	client clients.Client
}

func (m *mutableResolver) set(client clients.Client) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.client = client
}

func (m *mutableResolver) current() clients.Client {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.client
}

func (m *mutableResolver) Resolve(_ context.Context, clientID string) (clients.Client, error) {
	client := m.current()
	if clientID != client.ID {
		return clients.Client{}, fmt.Errorf("unknown client")
	}
	return client, nil
}

func (m *mutableResolver) Authorize(_ context.Context, clientID, redirectURI string) clients.AuthorizeResult {
	client := m.current()
	if clientID != client.ID {
		return clients.AuthorizeResult{ErrorPage: true, Status: http.StatusBadRequest}
	}
	if redirectURI == "" {
		redirectURI = client.RedirectURIs[0]
	}
	if !client.AllowsRedirectURI(redirectURI) {
		return clients.AuthorizeResult{ErrorPage: true, Status: http.StatusBadRequest}
	}
	return clients.AuthorizeResult{Client: client, RedirectURI: redirectURI}
}

func TestCHOST01HostsShownForNonStaticClients(t *testing.T) {
	client := cimdClient("Example MCP")
	env := startEnv(t, store.DriverSQLite, client)
	rec := env.completeURI(client, cimdLoopbackURI, "xyz")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{"Example MCP", "client.example.com", "127.0.0.1:51234", testResource, "openid", "profile"} {
		if !strings.Contains(body, want) {
			t.Fatalf("consent page missing %q: %s", want, body)
		}
	}
}

func TestCHOST02SelfAssertedNote(t *testing.T) {
	client := cimdClient("Example")
	env := startEnv(t, store.DriverSQLite, client)
	rec := env.completeURI(client, cimdLoopbackURI, "xyz")
	body := rec.Body.String()
	if !strings.Contains(strings.ToLower(body), selfAssertedNote) {
		t.Fatalf("consent page missing self-asserted statement: %s", body)
	}
}

func TestCHOST03RegisteredClientHosts(t *testing.T) {
	client := registeredClient()
	env := startEnv(t, store.DriverSQLite, client)
	rec := env.completeURI(client, registeredRedir, "xyz")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "app.example.com") {
		t.Fatalf("consent page missing redirect host: %s", body)
	}
	if strings.Contains(body, "Client host: "+registeredID) {
		t.Fatalf("registered client_id presented as a host: %s", body)
	}
}

func TestCHOST04FingerprintStored(t *testing.T) {
	for _, driver := range []string{store.DriverSQLite, store.DriverMySQL} {
		t.Run(driver, func(t *testing.T) {
			client := cimdClient("Example MCP")
			env := startEnv(t, driver, client)
			page := env.completeURI(client, cimdLoopbackURI, "xyz")
			form := parseConsentForm(t, page.Body.String())
			form.Set("decision", "approve")
			rec := env.postConsent(form, nil, testIssuer)
			if rec.Code != http.StatusFound {
				t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
			}
			got, err := env.store.LookupConsentFingerprint(context.Background(), env.user.ID, client.ID)
			if err != nil {
				t.Fatal(err)
			}
			if got.UserID != env.user.ID || got.ClientID != client.ID {
				t.Fatalf("stored consent = %+v", got)
			}
			if got.Fingerprint == "" || got.Fingerprint != Fingerprint(client) {
				t.Fatalf("fingerprint = %q, want %q", got.Fingerprint, Fingerprint(client))
			}
		})
	}
}

func TestCHOST05ChangedFingerprintAsksAgain(t *testing.T) {
	for _, driver := range []string{store.DriverSQLite, store.DriverMySQL} {
		t.Run(driver, func(t *testing.T) {
			client := cimdClient("Example MCP", cimdLoopbackURI)
			resolver := &mutableResolver{client: client}
			base := startEnv(t, driver, client)
			env := startEnvResolver(t, base, resolver)
			page := env.completeURI(client, cimdLoopbackURI, "xyz")
			form := parseConsentForm(t, page.Body.String())
			form.Set("decision", "approve")
			if rec := env.postConsent(form, nil, testIssuer); rec.Code != http.StatusFound {
				t.Fatalf("approve status = %d body %s", rec.Code, rec.Body.String())
			}
			stored, err := env.store.LookupConsentFingerprint(context.Background(), env.user.ID, client.ID)
			if err != nil {
				t.Fatal(err)
			}
			changed := cimdClient("Example MCP", cimdLoopbackURI, "http://127.0.0.1:51234/other")
			resolver.set(changed)
			if !FingerprintChanged(stored.Fingerprint, Fingerprint(changed)) {
				t.Fatal("fingerprint did not change after a redirect URI was added")
			}
			if !RequiresConsent(changed, stored.Fingerprint) {
				t.Fatal("changed fingerprint did not require consent")
			}
			again := env.completeURI(changed, cimdLoopbackURI, "again")
			if again.Code != http.StatusOK {
				t.Fatalf("second consent status = %d body %s", again.Code, again.Body.String())
			}
			if parseQuerySafe(again.Header().Get("Location")).Get("code") != "" {
				t.Fatal("changed CIMD document issued a code without consent")
			}
			if !strings.Contains(again.Body.String(), `action="/consent"`) {
				t.Fatalf("consent page missing after document change: %s", again.Body.String())
			}
		})
	}
}

func TestCHOST06HostsAndNamesEscaped(t *testing.T) {
	client := cimdClient(`<b>Example</b>`)
	env := startEnv(t, store.DriverSQLite, client)
	rec := env.completeURI(client, cimdLoopbackURI, "xyz")
	body := rec.Body.String()
	if strings.Contains(body, "<b>Example</b>") {
		t.Fatal("client name was not escaped")
	}
	if !strings.Contains(body, html.EscapeString(client.Name)) {
		t.Fatalf("escaped name missing: %s", body)
	}
	if !strings.Contains(body, "client.example.com") || !strings.Contains(body, "127.0.0.1") {
		t.Fatalf("escaped hosts missing: %s", body)
	}
}

func TestCHOST07StaticClientsSkipConsent(t *testing.T) {
	for _, driver := range []string{store.DriverSQLite, store.DriverMySQL} {
		t.Run(driver, func(t *testing.T) {
			env := startEnv(t, driver, preapprovedClient())
			rec := env.authorize(staticClient, "xyz")
			if rec.Code != http.StatusFound {
				t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
			}
			if parseQuery(t, rec.Header().Get("Location")).Get("code") == "" {
				t.Fatal("static client did not receive a code")
			}
			if strings.Contains(rec.Body.String(), "Approve") {
				t.Fatal("static client was shown a consent page")
			}
		})
	}
}

func TestDisplayedHostIsLowercasedWithNonDefaultPort(t *testing.T) {
	client := clients.Client{
		ID:           "https://CLIENT.example.com/oauth.json",
		Name:         "Example MCP",
		RedirectURIs: []string{"https://APP.example.com:8443/cb"},
		CIMD:         true,
	}
	env := startEnv(t, store.DriverSQLite, client)
	rec := env.completeURI(client, "https://APP.example.com:8443/cb", "xyz")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "Client host: client.example.com") {
		t.Fatalf("client_id host missing or not lowercased: %s", body)
	}
	if strings.Contains(body, "Client host: CLIENT.example.com") {
		t.Fatalf("client_id host was not lowercased: %s", body)
	}
	if !strings.Contains(body, "Redirect host: app.example.com:8443") {
		t.Fatalf("redirect host missing non-default port: %s", body)
	}
	if strings.Contains(body, "Redirect host: APP.example.com") {
		t.Fatalf("redirect host was not lowercased: %s", body)
	}
}

func TestDisplayedPunycodeHostStaysPunycode(t *testing.T) {
	client := clients.Client{
		ID:           "https://xn--exmple-cua.com/oauth.json",
		Name:         "Example MCP",
		RedirectURIs: []string{"https://xn--exmple-cua.com/cb"},
		CIMD:         true,
	}
	env := startEnv(t, store.DriverSQLite, client)
	rec := env.completeURI(client, "https://xn--exmple-cua.com/cb", "xyz")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "xn--exmple-cua.com") {
		t.Fatalf("punycode host missing: %s", body)
	}
	if strings.Contains(body, "exämple.com") {
		t.Fatalf("unicode host was displayed: %s", body)
	}
}

func TestApprovalRefusesChangedDocumentBetweenShowAndPost(t *testing.T) {
	for _, driver := range []string{store.DriverSQLite, store.DriverMySQL} {
		t.Run(driver, func(t *testing.T) {
			client := cimdClient("Example MCP", cimdLoopbackURI)
			resolver := &mutableResolver{client: client}
			base := startEnv(t, driver, client)
			env := startEnvResolver(t, base, resolver)
			page := env.completeURI(client, cimdLoopbackURI, "xyz")
			form := parseConsentForm(t, page.Body.String())
			form.Set("decision", "approve")
			changed := cimdClient("Example MCP", cimdLoopbackURI, "http://127.0.0.1:51234/other")
			resolver.set(changed)
			rec := env.postConsent(form, nil, testIssuer)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
			}
			if parseQuerySafe(rec.Header().Get("Location")).Get("code") != "" {
				t.Fatal("changed document issued a code")
			}
			if !strings.Contains(rec.Body.String(), `action="/consent"`) {
				t.Fatalf("consent page was not shown again: %s", rec.Body.String())
			}
			codes, err := env.store.ListAuthorizationCodes(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(codes) != 0 {
				t.Fatal("changed document stored a code")
			}
			if _, err := env.store.LookupConsentFingerprint(context.Background(), env.user.ID, client.ID); err == nil {
				t.Fatal("stale approval stored a last-consent fingerprint")
			}
		})
	}
}

func TestApprovalStoresDisplayedFingerprint(t *testing.T) {
	client := cimdClient("Example MCP", cimdLoopbackURI)
	env := startEnv(t, store.DriverSQLite, client)
	page := env.completeURI(client, cimdLoopbackURI, "xyz")
	listed, err := env.store.ListConsentRequests(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 1 || listed[0].Fingerprint != Fingerprint(client) {
		t.Fatalf("displayed fingerprint was not stored on the consent request: %+v", listed)
	}
	form := parseConsentForm(t, page.Body.String())
	form.Set("decision", "approve")
	rec := env.postConsent(form, nil, testIssuer)
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
	}
	got, err := env.store.LookupConsentFingerprint(context.Background(), env.user.ID, client.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Fingerprint != listed[0].Fingerprint {
		t.Fatalf("stored fingerprint = %q, want displayed %q", got.Fingerprint, listed[0].Fingerprint)
	}
}

func TestNameOnlyChangeBetweenShowAndPostStillApproves(t *testing.T) {
	client := cimdClient("Example MCP", cimdLoopbackURI)
	resolver := &mutableResolver{client: client}
	base := startEnv(t, store.DriverSQLite, client)
	env := startEnvResolver(t, base, resolver)
	page := env.completeURI(client, cimdLoopbackURI, "xyz")
	form := parseConsentForm(t, page.Body.String())
	form.Set("decision", "approve")
	resolver.set(cimdClient("Renamed", cimdLoopbackURI))
	rec := env.postConsent(form, nil, testIssuer)
	if rec.Code != http.StatusFound {
		t.Fatalf("name-only change refused approval: %d %s", rec.Code, rec.Body.String())
	}
	if parseQuery(t, rec.Header().Get("Location")).Get("code") == "" {
		t.Fatal("name-only change did not issue a code")
	}
}

func TestFingerprintEqualOnlyWhenRedirectsAndKeysUnchanged(t *testing.T) {
	base := cimdClient("Example MCP", cimdLoopbackURI)
	same := cimdClient("Renamed", cimdLoopbackURI)
	if Fingerprint(base) != Fingerprint(same) {
		t.Fatal("fingerprint changed when only the client name changed")
	}
	redirects := cimdClient("Example MCP", cimdLoopbackURI, "http://127.0.0.1/other")
	if Fingerprint(base) == Fingerprint(redirects) {
		t.Fatal("fingerprint stayed equal after redirect URIs changed")
	}
	keys := base
	keys.KeyMaterial = `{"kty":"OKP"}`
	if Fingerprint(base) == Fingerprint(keys) {
		t.Fatal("fingerprint stayed equal after key material changed")
	}
}

func TestConsentRequiresValidSession(t *testing.T) {
	env := startEnv(t, store.DriverSQLite, otherClient())
	pending := oauth.PendingAuthorization{
		ClientID:      testClientID,
		RedirectURI:   testRedirect,
		ClientState:   "xyz",
		HasState:      true,
		CodeChallenge: testChallenge,
		Resources:     []string{testResource},
		Scope:         testScope,
		Client:        otherClient(),
	}
	req := httptest.NewRequest(http.MethodGet, "/authorize", nil)
	rec := httptest.NewRecorder()
	env.oauth.CompleteAuthorization(rec, req, pending, env.user.ID, env.clock.Now())
	assertConsentError(t, rec)

	page := env.complete(otherClient(), "xyz")
	form := parseConsentForm(t, page.Body.String())
	form.Set("decision", "approve")
	post := httptest.NewRequest(http.MethodPost, "/consent", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	missing := httptest.NewRecorder()
	env.handler.ServeHTTP(missing, post)
	assertConsentError(t, missing)
}

func TestConsentDisabledUserIssuesNoCode(t *testing.T) {
	for _, driver := range []string{store.DriverSQLite, store.DriverMySQL} {
		t.Run(driver, func(t *testing.T) {
			env := startEnv(t, driver, otherClient())
			page := env.complete(otherClient(), "xyz")
			form := parseConsentForm(t, page.Body.String())
			form.Set("decision", "approve")
			if err := env.store.DisableUser(context.Background(), env.user.ID, env.clock.Now()); err != nil {
				t.Fatal(err)
			}
			rec := env.postConsent(form, nil, testIssuer)
			if rec.Header().Get("Location") != "" && parseQuerySafe(rec.Header().Get("Location")).Get("code") != "" {
				t.Fatal("disabled user received a code")
			}
			codes, err := env.store.ListAuthorizationCodes(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(codes) != 0 {
				t.Fatal("disabled user stored a code")
			}
		})
	}
}

func TestConsentRejectsTamperedRequest(t *testing.T) {
	env := startEnv(t, store.DriverSQLite, otherClient())
	page := env.complete(otherClient(), "xyz")
	base := parseConsentForm(t, page.Body.String())
	base.Set("decision", "approve")
	for _, tamper := range []url.Values{
		cloneForm(base, "client_id", "other-client"),
		cloneForm(base, "redirect_uri", "https://evil.example.com/callback"),
		cloneForm(base, "scope", "openid email"),
		cloneForm(base, "resource", "https://other.example.com/mcp"),
		cloneForm(base, "code_challenge", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
	} {
		assertConsentError(t, env.postConsent(tamper, nil, testIssuer))
	}
	codes, err := env.store.ListAuthorizationCodes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(codes) != 0 {
		t.Fatal("tampered consent issued a code")
	}
}

func TestConsentPageRefusesFraming(t *testing.T) {
	env := startEnv(t, store.DriverSQLite, otherClient())
	rec := env.complete(otherClient(), "xyz")
	if rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("X-Frame-Options = %q", rec.Header().Get("X-Frame-Options"))
	}
	csp := rec.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("CSP = %q", csp)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control = %q", rec.Header().Get("Cache-Control"))
	}
}

func TestConsentPageCSPAllowsStoredRedirectOrigin(t *testing.T) {
	env := startEnv(t, store.DriverSQLite, otherClient())
	rec := env.complete(otherClient(), "xyz")
	csp := rec.Header().Get("Content-Security-Policy")
	want := "form-action 'self' https://app.example.com"
	if !strings.Contains(csp, want) {
		t.Fatalf("CSP = %q, want %q", csp, want)
	}
	if strings.Contains(csp, "evil.example.com") {
		t.Fatalf("CSP used request input: %q", csp)
	}
	if rec.Header().Get("Referrer-Policy") != "same-origin" {
		t.Fatalf("Referrer-Policy = %q", rec.Header().Get("Referrer-Policy"))
	}
}

func TestConsentBrowserOriginNullApprovesAndDenies(t *testing.T) {
	for _, driver := range []string{store.DriverSQLite, store.DriverMySQL} {
		t.Run(driver, func(t *testing.T) {
			env := startEnv(t, driver, otherClient())
			page := env.complete(otherClient(), "xyz")
			form := parseConsentForm(t, page.Body.String())
			form.Set("decision", "approve")
			approve := env.postConsent(form, nil, "null")
			if approve.Code != http.StatusFound {
				t.Fatalf("approve status = %d body %s", approve.Code, approve.Body.String())
			}
			if parseQuery(t, approve.Header().Get("Location")).Get("code") == "" {
				t.Fatal("Origin null approve did not issue a code")
			}

			env2 := startEnv(t, driver, otherClient())
			page2 := env2.complete(otherClient(), "xyz")
			form2 := parseConsentForm(t, page2.Body.String())
			form2.Set("decision", "deny")
			deny := env2.postConsent(form2, nil, "null")
			if deny.Code != http.StatusFound {
				t.Fatalf("deny status = %d body %s", deny.Code, deny.Body.String())
			}
			parsed := parseQuery(t, deny.Header().Get("Location"))
			if parsed.Get("error") != "access_denied" || parsed.Get("code") != "" {
				t.Fatalf("deny location = %q", deny.Header().Get("Location"))
			}
		})
	}
}

func TestConsentOriginNullStillRequiresCSRFAndSession(t *testing.T) {
	env := startEnv(t, store.DriverSQLite, otherClient())
	page := env.complete(otherClient(), "xyz")
	form := parseConsentForm(t, page.Body.String())
	form.Set("decision", "approve")
	form.Set("csrf_token", "wrong")
	assertConsentError(t, env.postConsent(form, nil, "null"))

	form.Set("csrf_token", parseConsentForm(t, page.Body.String()).Get("csrf_token"))
	post := httptest.NewRequest(http.MethodPost, "/consent", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.Header.Set("Origin", "null")
	missing := httptest.NewRecorder()
	env.handler.ServeHTTP(missing, post)
	assertConsentError(t, missing)
}

func TestConsentRateLimiterEvictsOldestAddress(t *testing.T) {
	limiter := limit.NewLimiter(1, time.Minute)
	limiter.SetMaxTracked(2)
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	if ok, _ := limiter.Allow("192.0.2.1", now); !ok {
		t.Fatal("first address was limited")
	}
	if ok, _ := limiter.Allow("192.0.2.2", now); !ok {
		t.Fatal("second address was limited")
	}
	if ok, _ := limiter.Allow("192.0.2.3", now); !ok {
		t.Fatal("third address was limited")
	}
	if limiter.Tracked() != 2 {
		t.Fatalf("tracked addresses = %d, want 2", limiter.Tracked())
	}
	if limiter.Has("192.0.2.1") {
		t.Fatal("oldest address was not evicted")
	}
}

func TestConsentCrossSiteOriginRefused(t *testing.T) {
	env := startEnv(t, store.DriverSQLite, otherClient())
	page := env.complete(otherClient(), "xyz")
	form := parseConsentForm(t, page.Body.String())
	form.Set("decision", "approve")
	rec := env.postConsent(form, nil, "https://evil.example.com")
	assertConsentError(t, rec)
}

func TestConsentConcurrentApproveIssuesOneCode(t *testing.T) {
	for _, driver := range []string{store.DriverSQLite, store.DriverMySQL} {
		t.Run(driver, func(t *testing.T) {
			env := startEnv(t, driver, otherClient())
			page := env.complete(otherClient(), "xyz")
			form := parseConsentForm(t, page.Body.String())
			form.Set("decision", "approve")
			var wg sync.WaitGroup
			codes := make(chan string, 2)
			for i := 0; i < 2; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					rec := env.postConsent(cloneForm(form, "", ""), nil, testIssuer)
					codes <- parseQuerySafe(rec.Header().Get("Location")).Get("code")
				}()
			}
			wg.Wait()
			close(codes)
			var issued int
			for code := range codes {
				if code != "" {
					issued++
				}
			}
			if issued != 1 {
				t.Fatalf("issued codes = %d, want 1", issued)
			}
		})
	}
}

func cloneForm(form url.Values, key, value string) url.Values {
	out := url.Values{}
	for k, values := range form {
		out[k] = append([]string(nil), values...)
	}
	if key != "" {
		out.Set(key, value)
	}
	return out
}

func assertConsentError(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 body %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Location") != "" {
		t.Fatalf("error redirected to %q", rec.Header().Get("Location"))
	}
}

func parseQuery(t *testing.T, raw string) url.Values {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u.Query()
}

func parseQuerySafe(raw string) url.Values {
	u, err := url.Parse(raw)
	if err != nil {
		return url.Values{}
	}
	return u.Query()
}

func migratedStore(t *testing.T, driver string) *store.SQLStore {
	t.Helper()
	dsn := filepath.Join(t.TempDir(), "consent.db")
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
	name := fmt.Sprintf("poorter_consent_%d", time.Now().UnixNano())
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
