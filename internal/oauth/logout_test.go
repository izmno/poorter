package oauth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/izmno/poorter/internal/clients"
	"github.com/izmno/poorter/internal/keys"
	"github.com/izmno/poorter/internal/oidc"
	"github.com/izmno/poorter/internal/store"
)

const testPostLogout = "https://app.example.com/signed-out"

func TestOUT01SessionRevoked(t *testing.T) {
	for _, tc := range oauthDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			env := newLogoutEnv(t, tc.driver)
			cookie := env.insertSession(t)
			hint := env.idToken(t)
			rec := env.logoutGET(t, url.Values{"id_token_hint": {hint}}, cookie)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
			}
			assertSessionRevoked(t, env, cookie)
		})
	}
}

func TestOUT02CookieCleared(t *testing.T) {
	for _, tc := range oauthDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			env := newLogoutEnv(t, tc.driver)
			cookie := env.insertSession(t)
			hint := env.idToken(t)
			rec := env.logoutGET(t, url.Values{"id_token_hint": {hint}}, cookie)
			assertSessionCookieCleared(t, rec)
		})
	}
}

func TestOUT03RegisteredPostLogoutRedirect(t *testing.T) {
	env := newLogoutEnv(t, store.DriverSQLite)
	cookie := env.insertSession(t)
	hint := env.idToken(t)
	rec := env.logoutGET(t, url.Values{
		"id_token_hint":            {hint},
		"post_logout_redirect_uri": {testPostLogout},
		"state":                    {"xyz"},
	}, cookie)
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Location"); got != testPostLogout+"?state=xyz" {
		t.Fatalf("Location = %q", got)
	}
}

func TestOUT03ClientIDIdentifiesRegisteredRedirect(t *testing.T) {
	env := newLogoutEnv(t, store.DriverSQLite)
	rec := env.logoutGET(t, url.Values{
		"client_id":                {testClientID},
		"post_logout_redirect_uri": {testPostLogout},
		"state":                    {"xyz"},
	}, nil)
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Location"); got != testPostLogout+"?state=xyz" {
		t.Fatalf("Location = %q", got)
	}
}

func TestOUT04UnregisteredPostLogoutRedirect(t *testing.T) {
	env := newLogoutEnv(t, store.DriverSQLite)
	cookie := env.insertSession(t)
	hint := env.idToken(t)
	rec := env.logoutGET(t, url.Values{
		"id_token_hint":            {hint},
		"post_logout_redirect_uri": {"https://evil.example.com/"},
	}, cookie)
	assertSignedOutPage(t, rec)
}

func TestOUT04ClientCannotBeIdentified(t *testing.T) {
	env := newLogoutEnv(t, store.DriverSQLite)
	rec := env.logoutGET(t, url.Values{
		"post_logout_redirect_uri": {testPostLogout},
	}, nil)
	assertSignedOutPage(t, rec)
}

func TestOUT05NoPostLogoutRedirect(t *testing.T) {
	env := newLogoutEnv(t, store.DriverSQLite)
	cookie := env.insertSession(t)
	hint := env.idToken(t)
	rec := env.logoutGET(t, url.Values{"id_token_hint": {hint}}, cookie)
	assertSignedOutPage(t, rec)
}

func TestOUT06InvalidIDTokenHint(t *testing.T) {
	for _, tc := range oauthDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			env := newLogoutEnv(t, tc.driver)
			cookie := env.insertSession(t)
			rec := env.logoutGET(t, url.Values{
				"id_token_hint":            {"garbage"},
				"post_logout_redirect_uri": {testPostLogout},
			}, cookie)
			if rec.Header().Get("Location") != "" {
				t.Fatalf("invalid hint redirected to %q", rec.Header().Get("Location"))
			}
			if !strings.Contains(rec.Body.String(), "Sign out of this browser?") {
				t.Fatalf("expected confirmation page, body %s", rec.Body.String())
			}
			assertSessionLive(t, env, cookie)

			confirm := env.confirmLogout(t, rec, url.Values{
				"id_token_hint":            {"garbage"},
				"post_logout_redirect_uri": {testPostLogout},
			}, cookie)
			assertSignedOutPage(t, confirm)
			assertSessionRevoked(t, env, cookie)
			assertSessionCookieCleared(t, confirm)
		})
	}
}

func TestOUT07LogoutWithoutSession(t *testing.T) {
	env := newLogoutEnv(t, store.DriverSQLite)
	rec := env.logoutGET(t, nil, nil)
	assertSignedOutPage(t, rec)
	assertSessionCookieCleared(t, rec)
}

func TestOUT08DiscoveryListsEndSessionEndpoint(t *testing.T) {
	env := newLogoutEnv(t, store.DriverSQLite)
	mux := oidc.New(oidc.Options{Issuer: testIssuer, Keys: env.store})
	if err := mux.Register(oidc.Endpoint{
		Kind:    oidc.EndSession,
		Path:    "/logout",
		Handler: env.handler,
	}); err != nil {
		t.Fatal(err)
	}
	disc := httptest.NewRecorder()
	mux.ServeHTTP(disc, httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil))
	if disc.Code != http.StatusOK {
		t.Fatalf("discovery status = %d", disc.Code)
	}
	if !strings.Contains(disc.Body.String(), `"end_session_endpoint":"`+testIssuer+`/logout"`) {
		t.Fatalf("discovery = %s", disc.Body.String())
	}
}

func TestOUT09RefreshTokensUnchanged(t *testing.T) {
	for _, tc := range oauthDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			env := newLogoutEnv(t, tc.driver)
			issued := exchangeOffline(t, env.tokenEnv)
			refresh := issued["refresh_token"].(string)
			cookie := env.insertSession(t)
			hint, _ := issued["id_token"].(string)
			rec := env.logoutGET(t, url.Values{"id_token_hint": {hint}}, cookie)
			if rec.Code != http.StatusOK {
				t.Fatalf("logout status = %d", rec.Code)
			}
			assertTokenOK(t, env.post(t, refreshForm(refresh, testClientID, "")))
		})
	}
}

func TestLogoutHintForOtherUserRequiresConfirmation(t *testing.T) {
	for _, tc := range oauthDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			env := newLogoutEnv(t, tc.driver)
			cookie := env.insertSession(t)
			hint := env.idTokenFor(t, "user-2")
			rec := env.logoutGET(t, url.Values{
				"id_token_hint":            {hint},
				"post_logout_redirect_uri": {testPostLogout},
				"state":                    {"xyz"},
			}, cookie)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
			}
			if rec.Header().Get("Location") != "" {
				t.Fatalf("other-user hint redirected to %q", rec.Header().Get("Location"))
			}
			if !strings.Contains(rec.Body.String(), "Sign out of this browser?") {
				t.Fatalf("expected confirmation page, body %s", rec.Body.String())
			}
			assertSessionLive(t, env, cookie)

			confirm := env.confirmLogout(t, rec, url.Values{
				"id_token_hint":            {hint},
				"post_logout_redirect_uri": {testPostLogout},
				"state":                    {"xyz"},
			}, cookie)
			if confirm.Code != http.StatusSeeOther {
				t.Fatalf("confirmed status = %d body %s", confirm.Code, confirm.Body.String())
			}
			if got := confirm.Header().Get("Location"); got != testPostLogout+"?state=xyz" {
				t.Fatalf("Location = %q", got)
			}
			assertSessionRevoked(t, env, cookie)
		})
	}
}

func TestLogoutConfirmedPOSTRedirectsWith303(t *testing.T) {
	for _, tc := range oauthDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			env := newLogoutEnv(t, tc.driver)
			cookie := env.insertSession(t)
			rec := env.logoutGET(t, url.Values{
				"client_id":                {testClientID},
				"post_logout_redirect_uri": {testPostLogout},
				"state":                    {"xyz"},
			}, cookie)
			if rec.Header().Get("Location") != "" {
				t.Fatalf("GET confirmation redirected to %q", rec.Header().Get("Location"))
			}
			if got := rec.Header().Get("Referrer-Policy"); got != "same-origin" {
				t.Fatalf("Referrer-Policy = %q", got)
			}
			csp := rec.Header().Get("Content-Security-Policy")
			if !strings.Contains(csp, "form-action 'self' https://app.example.com") {
				t.Fatalf("confirmation CSP = %q", csp)
			}
			assertSessionLive(t, env, cookie)

			confirm := env.confirmLogout(t, rec, url.Values{
				"client_id":                {testClientID},
				"post_logout_redirect_uri": {testPostLogout},
				"state":                    {"xyz"},
			}, cookie)
			if confirm.Code != http.StatusSeeOther {
				t.Fatalf("status = %d body %s", confirm.Code, confirm.Body.String())
			}
			if got := confirm.Header().Get("Location"); got != testPostLogout+"?state=xyz" {
				t.Fatalf("Location = %q", got)
			}
			assertSessionRevoked(t, env, cookie)
			assertSessionCookieCleared(t, confirm)
		})
	}
}

func TestLogoutConfirmPOSTAcceptsNullOriginWithCSRF(t *testing.T) {
	for _, tc := range oauthDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			env := newLogoutEnv(t, tc.driver)
			cookie := env.insertSession(t)
			rec := env.logoutGET(t, url.Values{
				"client_id":                {testClientID},
				"post_logout_redirect_uri": {testPostLogout},
				"state":                    {"xyz"},
			}, cookie)
			if rec.Header().Get("Referrer-Policy") != "same-origin" {
				t.Fatalf("Referrer-Policy = %q", rec.Header().Get("Referrer-Policy"))
			}

			csrf := csrfCookieFrom(t, rec)
			token := csrfTokenFromPage(t, rec.Body.String())
			denied := env.logoutPOST(t, url.Values{
				"client_id":                {testClientID},
				"post_logout_redirect_uri": {testPostLogout},
				"state":                    {"xyz"},
			}, cookie, csrf, "null")
			if denied.Header().Get("Location") != "" {
				t.Fatal("null Origin without CSRF token redirected")
			}
			assertSessionLive(t, env, cookie)

			confirm := env.logoutPOST(t, url.Values{
				"csrf":                     {token},
				"client_id":                {testClientID},
				"post_logout_redirect_uri": {testPostLogout},
				"state":                    {"xyz"},
			}, cookie, csrf, "null")
			if confirm.Code != http.StatusSeeOther {
				t.Fatalf("status = %d body %s", confirm.Code, confirm.Body.String())
			}
			if got := confirm.Header().Get("Location"); got != testPostLogout+"?state=xyz" {
				t.Fatalf("Location = %q", got)
			}
			assertSessionRevoked(t, env, cookie)
		})
	}
}

func TestLogoutConfirmCSPOmitsUnvalidatedRedirectOrigin(t *testing.T) {
	env := newLogoutEnv(t, store.DriverSQLite)
	cookie := env.insertSession(t)
	rec := env.logoutGET(t, url.Values{
		"post_logout_redirect_uri": {"https://evil.example.com/"},
	}, cookie)
	csp := rec.Header().Get("Content-Security-Policy")
	if strings.Contains(csp, "evil.example.com") {
		t.Fatalf("unvalidated origin appeared in CSP %q", csp)
	}
	if !strings.Contains(csp, "form-action 'self'") {
		t.Fatalf("confirmation CSP = %q", csp)
	}
}

func TestLogoutGETWithoutHintRequiresConfirmation(t *testing.T) {
	for _, tc := range oauthDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			env := newLogoutEnv(t, tc.driver)
			cookie := env.insertSession(t)
			rec := env.logoutGET(t, nil, cookie)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d", rec.Code)
			}
			if rec.Header().Get("Location") != "" {
				t.Fatal("confirmation redirected")
			}
			if !strings.Contains(rec.Body.String(), "Sign out of this browser?") {
				t.Fatalf("body = %s", rec.Body.String())
			}
			assertSessionLive(t, env, cookie)

			denied := env.logoutPOST(t, url.Values{}, cookie, nil, "")
			if denied.Header().Get("Location") != "" {
				t.Fatal("POST without CSRF redirected")
			}
			assertSessionLive(t, env, cookie)

			confirm := env.confirmLogout(t, rec, nil, cookie)
			assertSignedOutPage(t, confirm)
			assertSessionRevoked(t, env, cookie)
		})
	}
}

func TestLogoutExpiredHintStillRedirects(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	env := newLogoutEnvAt(t, store.DriverSQLite, func() time.Time { return now })
	hint := env.idToken(t)
	env.now = now.Add(time.Hour)
	env.handler.now = func() time.Time { return env.now }
	rec := env.logoutGET(t, url.Values{
		"id_token_hint":            {hint},
		"post_logout_redirect_uri": {testPostLogout},
		"state":                    {"xyz"},
	}, nil)
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Location"); got != testPostLogout+"?state=xyz" {
		t.Fatalf("Location = %q", got)
	}
}

func TestLogoutWrongIssuerHintDoesNotRedirect(t *testing.T) {
	env := newLogoutEnv(t, store.DriverSQLite)
	hint := env.idToken(t)
	parts := strings.Split(hint, ".")
	if len(parts) != 3 {
		t.Fatal("id token is not a JWT")
	}
	rec := env.logoutGET(t, url.Values{
		"id_token_hint":            {parts[0] + "." + parts[1] + ".aaaa"},
		"post_logout_redirect_uri": {testPostLogout},
		"client_id":                {testClientID},
	}, nil)
	assertSignedOutPage(t, rec)
}

func TestLogoutTwiceShowsSignedOut(t *testing.T) {
	env := newLogoutEnv(t, store.DriverSQLite)
	cookie := env.insertSession(t)
	hint := env.idToken(t)
	first := env.logoutGET(t, url.Values{"id_token_hint": {hint}}, cookie)
	assertSignedOutPage(t, first)
	second := env.logoutGET(t, nil, cookie)
	assertSignedOutPage(t, second)
}

type logoutEnv struct {
	*tokenEnv
	now time.Time
}

func newLogoutEnv(t *testing.T, driver string) *logoutEnv {
	t.Helper()
	return newLogoutEnvAt(t, driver, nil)
}

func newLogoutEnvAt(t *testing.T, driver string, now func() time.Time) *logoutEnv {
	t.Helper()
	st := migratedOAuthStore(t, driver)
	master := testOAuthMasterKey()
	if _, _, err := keys.Generate(context.Background(), st, master, "rs256"); err != nil {
		t.Fatal(err)
	}
	list := []clients.Client{{
		ID:                     testClientID,
		RedirectURIs:           []string{testRedirect},
		PostLogoutRedirectURIs: []string{testPostLogout},
	}}
	reg, err := clients.NewRegistry(list)
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := clients.NewResolver(clients.ResolverOptions{Static: reg})
	if err != nil {
		t.Fatal(err)
	}
	env := &logoutEnv{tokenEnv: &tokenEnv{store: st, clients: list}, now: time.Now().UTC()}
	clock := now
	if clock == nil {
		clock = func() time.Time { return env.now }
	}
	opts := Options{
		Issuer:             testIssuer,
		Audience:           testAudience,
		AllowedResources:   testAllowedResources,
		Clients:            resolver,
		Codes:              st,
		Tokens:             st,
		Users:              st,
		IssueGuard:         st,
		Refresh:            st,
		Keys:               st,
		Signer:             keys.NewSigner(st, master),
		Sessions:           st,
		Now:                clock,
		AuthorizeRateLimit: 10000,
		SignIn: func(context.Context, *http.Request) (SignInResult, error) {
			return SignInResult{Subject: "user-1"}, nil
		},
	}
	env.handler = New(opts)
	return env
}

func (e *logoutEnv) insertSession(t *testing.T) *http.Cookie {
	t.Helper()
	id := "session-id-with-enough-entropy"
	now := e.handler.now()
	if err := e.store.InsertSession(context.Background(), store.Session{
		SessionHash: store.HashSessionID(id),
		UserID:      "user-1",
		CreatedAt:   now,
		LastUsedAt:  now,
		AuthTime:    now,
	}); err != nil {
		t.Fatal(err)
	}
	return &http.Cookie{Name: sessionCookieName, Value: id}
}

func (e *logoutEnv) idToken(t *testing.T) string {
	t.Helper()
	return e.idTokenFor(t, "user-1")
}

func (e *logoutEnv) idTokenFor(t *testing.T, subject string) string {
	t.Helper()
	prev := e.handler.signIn
	e.handler.signIn = func(context.Context, *http.Request) (SignInResult, error) {
		return SignInResult{Subject: subject}, nil
	}
	defer func() { e.handler.signIn = prev }()
	code := e.issue(t, "scope=openid", "nonce="+testNonce)
	rec := e.post(t, publicTokenForm(code, testVerifier))
	assertTokenOK(t, rec)
	idToken, _ := decodeTokenBody(t, rec)["id_token"].(string)
	if idToken == "" {
		t.Fatal("missing id_token")
	}
	_, claims := verifyJWT(t, e.tokenEnv, idToken)
	if claims["sub"] != subject {
		t.Fatalf("id token sub = %v, want %s", claims["sub"], subject)
	}
	return idToken
}

func (e *logoutEnv) logoutGET(t *testing.T, query url.Values, cookie *http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	path := logoutPath
	if len(query) > 0 {
		path += "?" + query.Encode()
	}
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

func (e *logoutEnv) logoutPOST(t *testing.T, form url.Values, session, csrf *http.Cookie, origin string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, logoutPath, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if session != nil {
		req.AddCookie(session)
	}
	if csrf != nil {
		req.AddCookie(csrf)
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

func (e *logoutEnv) confirmLogout(t *testing.T, confirm *httptest.ResponseRecorder, extra url.Values, session *http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	csrf := csrfCookieFrom(t, confirm)
	token := csrfTokenFromPage(t, confirm.Body.String())
	form := url.Values{"csrf": {token}}
	for key, values := range extra {
		form[key] = values
	}
	return e.logoutPOST(t, form, session, csrf, testIssuer)
}

func csrfCookieFrom(t *testing.T, rec *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == logoutCSRFCookieName {
			return cookie
		}
	}
	t.Fatal("missing logout CSRF cookie")
	return nil
}

func csrfTokenFromPage(t *testing.T, body string) string {
	t.Helper()
	const marker = `name="csrf" value="`
	i := strings.Index(body, marker)
	if i < 0 {
		t.Fatalf("missing csrf field in %s", body)
	}
	rest := body[i+len(marker):]
	j := strings.Index(rest, `"`)
	if j < 0 {
		t.Fatal("unterminated csrf field")
	}
	return rest[:j]
}

func assertSignedOutPage(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Location") != "" {
		t.Fatalf("Location = %q", rec.Header().Get("Location"))
	}
	if !strings.Contains(rec.Body.String(), "You are signed out.") {
		t.Fatalf("body = %s", rec.Body.String())
	}
}

func assertSessionCookieCleared(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	for _, raw := range rec.Header().Values("Set-Cookie") {
		if !strings.HasPrefix(raw, sessionCookieName+"=") {
			continue
		}
		if strings.Contains(raw, "Max-Age=0") || strings.Contains(strings.ToLower(raw), "expires=") {
			return
		}
		t.Fatalf("session cookie was not cleared: %q", raw)
	}
	t.Fatal("missing session Set-Cookie")
}

func assertSessionRevoked(t *testing.T, env *logoutEnv, cookie *http.Cookie) {
	t.Helper()
	rec, err := env.store.GetSession(context.Background(), store.HashSessionID(cookie.Value))
	if err != nil {
		t.Fatal(err)
	}
	if rec.RevokedAt.IsZero() {
		t.Fatal("session was not revoked")
	}
	if _, err := env.store.UseSession(context.Background(), store.HashSessionID(cookie.Value), env.handler.now(), 12*time.Hour, 7*24*time.Hour); err == nil {
		t.Fatal("revoked session was still usable")
	}
}

func assertSessionLive(t *testing.T, env *logoutEnv, cookie *http.Cookie) {
	t.Helper()
	rec, err := env.store.GetSession(context.Background(), store.HashSessionID(cookie.Value))
	if err != nil {
		t.Fatal(err)
	}
	if !rec.RevokedAt.IsZero() {
		t.Fatal("session was revoked")
	}
}
