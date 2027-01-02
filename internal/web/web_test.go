package web_test

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/izmno/poorter/internal/clients"
	"github.com/izmno/poorter/internal/consent"
	"github.com/izmno/poorter/internal/oauth"
	"github.com/izmno/poorter/internal/store"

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
	sessionCookie = "__Host-poorter_session"
)

var remoteAsset = regexp.MustCompile(`(?i)\b(?:src|href)\s*=\s*["']?\s*https?://`)

type pageEnv struct {
	handler http.Handler
	session string
	user    store.User
	oauth   *oauth.Handler
	consent *consent.Handler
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
	if redirectURI != s.client.RedirectURIs[0] {
		return clients.AuthorizeResult{ErrorPage: true, Status: http.StatusBadRequest}
	}
	return clients.AuthorizeResult{Client: s.client, RedirectURI: redirectURI}
}

func startPages(t *testing.T, client clients.Client) *pageEnv {
	t.Helper()
	st := migratedStore(t)
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	user, err := st.CreateOperatorUser(context.Background(), "user@example.com", now)
	if err != nil {
		t.Fatal(err)
	}
	sessionID := "session-id-with-enough-entropy-value"
	if err := st.InsertSession(context.Background(), store.Session{
		SessionHash: store.HashSessionID(sessionID),
		UserID:      user.ID,
		CreatedAt:   now,
		LastUsedAt:  now,
		AuthTime:    now,
	}); err != nil {
		t.Fatal(err)
	}
	resolver := staticResolver{client: client}
	consentHandler := consent.New(consent.Options{
		Issuer:       testIssuer,
		Requests:     st,
		Sessions:     st,
		Users:        st,
		Clients:      resolver,
		Fingerprints: st,
		Now:          func() time.Time { return now },
	})
	oauthHandler := oauth.New(oauth.Options{
		Issuer:             testIssuer,
		AllowedResources:   []string{testResource},
		Clients:            resolver,
		Codes:              st,
		Sessions:           st,
		StartConsent:       consentHandler.StartConsent,
		Now:                func() time.Time { return now },
		AuthorizeRateLimit: 10000,
		SignIn: func(context.Context, *http.Request) (oauth.SignInResult, error) {
			return oauth.SignInResult{Subject: user.ID, AuthTime: now}, nil
		},
	})
	consentHandler.SetFinisher(oauthHandler)
	mux := http.NewServeMux()
	mux.Handle("/authorize", oauthHandler)
	mux.Handle("/consent", consentHandler)
	mux.Handle("/logout", oauthHandler)
	return &pageEnv{handler: mux, session: sessionID, user: user, oauth: oauthHandler, consent: consentHandler}
}

func otherClient() clients.Client {
	return clients.Client{
		ID:                     testClientID,
		Name:                   testClient,
		RedirectURIs:           []string{testRedirect},
		PostLogoutRedirectURIs: []string{"https://app.example.com/signed-out"},
		PreApproved:            false,
	}
}

func (e *pageEnv) consentPage(t *testing.T, client clients.Client) *httptest.ResponseRecorder {
	t.Helper()
	pending := oauth.PendingAuthorization{
		ClientID:          client.ID,
		RedirectURI:       testRedirect,
		ClientState:       "xyz",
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
	e.oauth.CompleteAuthorization(rec, req, pending, e.user.ID, time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC))
	return rec
}

func (e *pageEnv) errorPage(t *testing.T, query string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/authorize?"+query, nil)
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

func (e *pageEnv) signedOutPage(t *testing.T) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/logout", nil)
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

func (e *pageEnv) logoutConfirmPage(t *testing.T) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/logout", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: e.session})
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

func layoutSignature(t *testing.T, body string) string {
	t.Helper()
	start := strings.Index(body, "<style>")
	end := strings.Index(body, "</style>")
	if start < 0 || end < 0 || end <= start {
		t.Fatalf("shared style block missing: %s", body)
	}
	if !strings.Contains(body, `<main class="page">`) {
		t.Fatalf("shared layout wrapper missing: %s", body)
	}
	if !strings.Contains(body, `<html lang="en">`) {
		t.Fatalf("shared html layout missing: %s", body)
	}
	return body[start : end+len("</style>")]
}

func assertNoRemoteAssets(t *testing.T, body string) {
	t.Helper()
	if remoteAsset.FindString(body) != "" {
		t.Fatalf("remote asset reference found: %s", body)
	}
	if strings.Contains(strings.ToLower(body), "url(http://") || strings.Contains(strings.ToLower(body), "url(https://") {
		t.Fatalf("remote CSS asset found: %s", body)
	}
	if !strings.Contains(body, "<style>") {
		t.Fatalf("embedded styles missing: %s", body)
	}
}

func assertNoScriptAllowed(t *testing.T, csp, body string) {
	t.Helper()
	if !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("CSP missing frame-ancestors: %q", csp)
	}
	if strings.Contains(csp, "script-src") && !strings.Contains(csp, "script-src 'none'") {
		t.Fatalf("CSP allows script: %q", csp)
	}
	if !strings.Contains(csp, "default-src 'none'") && !strings.Contains(csp, "script-src 'none'") {
		t.Fatalf("CSP does not block script: %q", csp)
	}
	if strings.Contains(strings.ToLower(body), "<script") {
		t.Fatalf("page contains a script element: %s", body)
	}
}

func TestWEB01OneTemplateSet(t *testing.T) {
	env := startPages(t, otherClient())
	consentBody := env.consentPage(t, otherClient()).Body.String()
	errorBody := env.errorPage(t, "response_type=code&client_id=ghost").Body.String()
	signedOutBody := env.signedOutPage(t).Body.String()
	consentLayout := layoutSignature(t, consentBody)
	errorLayout := layoutSignature(t, errorBody)
	signedOutLayout := layoutSignature(t, signedOutBody)
	if consentLayout != errorLayout || consentLayout != signedOutLayout {
		t.Fatalf("pages do not share one layout:\nconsent %q\nerror %q\nsigned-out %q", consentLayout, errorLayout, signedOutLayout)
	}
}

func TestWEB02NoRemoteAssets(t *testing.T) {
	env := startPages(t, otherClient())
	pages := map[string]string{
		"consent":    env.consentPage(t, otherClient()).Body.String(),
		"error":      env.errorPage(t, "response_type=code&client_id=ghost").Body.String(),
		"signed-out": env.signedOutPage(t).Body.String(),
		"logout":     env.logoutConfirmPage(t).Body.String(),
	}
	for name, body := range pages {
		t.Run(name, func(t *testing.T) {
			assertNoRemoteAssets(t, body)
		})
	}
}

func TestWEB03ContentSecurityPolicy(t *testing.T) {
	env := startPages(t, otherClient())
	consentRec := env.consentPage(t, otherClient())
	errorRec := env.errorPage(t, "response_type=code&client_id=ghost")
	assertNoScriptAllowed(t, consentRec.Header().Get("Content-Security-Policy"), consentRec.Body.String())
	assertNoScriptAllowed(t, errorRec.Header().Get("Content-Security-Policy"), errorRec.Body.String())
}

func TestWEB04FramingReferrerAndCachingHeaders(t *testing.T) {
	env := startPages(t, otherClient())
	pages := []struct {
		name     string
		rec      *httptest.ResponseRecorder
		referrer string
	}{
		{name: "consent", rec: env.consentPage(t, otherClient()), referrer: "same-origin"},
		{name: "error", rec: env.errorPage(t, "response_type=code&client_id=ghost"), referrer: "no-referrer"},
		{name: "signed-out", rec: env.signedOutPage(t), referrer: "no-referrer"},
		{name: "logout-confirm", rec: env.logoutConfirmPage(t), referrer: "same-origin"},
	}
	for _, page := range pages {
		t.Run(page.name, func(t *testing.T) {
			if got := page.rec.Header().Get("X-Frame-Options"); got != "DENY" {
				t.Fatalf("X-Frame-Options = %q", got)
			}
			if got := page.rec.Header().Get("Cache-Control"); got != "no-store" {
				t.Fatalf("Cache-Control = %q", got)
			}
			if got := page.rec.Header().Get("Referrer-Policy"); got != page.referrer {
				t.Fatalf("Referrer-Policy = %q, want %q", got, page.referrer)
			}
		})
	}
}

func TestWEB05ErrorPagesHideSecrets(t *testing.T) {
	env := startPages(t, otherClient())
	req := httptest.NewRequest(http.MethodGet, "/authorize?response_type=code&client_id=ghost&code=SECRETCODE123&access_token=TOKENSECRET&client_secret=CLIENTSECRET", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: "SESSIONSECRET"})
	req.Header.Set("Authorization", "Bearer AUTHSECRET")
	rec := httptest.NewRecorder()
	env.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, secret := range []string{"SECRETCODE123", "SESSIONSECRET", "TOKENSECRET", "CLIENTSECRET", "AUTHSECRET"} {
		if strings.Contains(body, secret) {
			t.Fatalf("error page contained %s: %s", secret, body)
		}
	}
}

func TestWEB06OutputEscaping(t *testing.T) {
	client := otherClient()
	client.Name = `<script>alert(1)</script>`
	env := startPages(t, client)
	rec := env.consentPage(t, client)
	body := rec.Body.String()
	if strings.Contains(body, "<script>alert(1)</script>") {
		t.Fatal("client name was not escaped")
	}
	if !strings.Contains(body, html.EscapeString(client.Name)) {
		t.Fatalf("escaped name missing: %s", body)
	}
	if strings.Contains(strings.ToLower(body), "<script") {
		t.Fatalf("executable script element present: %s", body)
	}
}

func TestWEB07PageConditionsAndStatusCodesUnchanged(t *testing.T) {
	env := startPages(t, otherClient())
	consentRec := env.consentPage(t, otherClient())
	if consentRec.Code != http.StatusOK {
		t.Fatalf("consent status = %d", consentRec.Code)
	}
	if !strings.Contains(consentRec.Body.String(), `action="/consent"`) {
		t.Fatalf("consent form missing: %s", consentRec.Body.String())
	}
	errorRec := env.errorPage(t, "response_type=code&client_id=ghost")
	if errorRec.Code != http.StatusBadRequest {
		t.Fatalf("error status = %d", errorRec.Code)
	}
	if errorRec.Header().Get("Location") != "" {
		t.Fatalf("error page redirected to %q", errorRec.Header().Get("Location"))
	}
	signedOut := env.signedOutPage(t)
	if signedOut.Code != http.StatusOK {
		t.Fatalf("signed-out status = %d", signedOut.Code)
	}
	if !strings.Contains(signedOut.Body.String(), "You are signed out.") {
		t.Fatalf("signed-out body = %s", signedOut.Body.String())
	}
	confirm := env.logoutConfirmPage(t)
	if confirm.Code != http.StatusOK {
		t.Fatalf("logout confirm status = %d", confirm.Code)
	}
	if !strings.Contains(confirm.Body.String(), "Sign out of this browser?") {
		t.Fatalf("logout confirm body = %s", confirm.Body.String())
	}
}

func TestPreservedFormActionAndCSRF(t *testing.T) {
	env := startPages(t, otherClient())
	consentRec := env.consentPage(t, otherClient())
	csp := consentRec.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "form-action 'self' https://app.example.com") {
		t.Fatalf("consent CSP = %q", csp)
	}
	if consentRec.Header().Get("Referrer-Policy") != "same-origin" {
		t.Fatalf("consent Referrer-Policy = %q", consentRec.Header().Get("Referrer-Policy"))
	}
	if !strings.Contains(consentRec.Body.String(), `name="csrf_token"`) {
		t.Fatal("consent page missing CSRF token field")
	}

	confirm := env.logoutConfirmPage(t)
	if confirm.Header().Get("Referrer-Policy") != "same-origin" {
		t.Fatalf("logout Referrer-Policy = %q", confirm.Header().Get("Referrer-Policy"))
	}
	if !strings.Contains(confirm.Header().Get("Content-Security-Policy"), "form-action 'self'") {
		t.Fatalf("logout CSP = %q", confirm.Header().Get("Content-Security-Policy"))
	}
	if !strings.Contains(confirm.Body.String(), `name="csrf"`) {
		t.Fatal("logout confirmation missing CSRF token field")
	}

	withRedirect := httptest.NewRequest(http.MethodGet, "/logout?"+url.Values{
		"client_id":                {testClientID},
		"post_logout_redirect_uri": {"https://app.example.com/signed-out"},
	}.Encode(), nil)
	withRedirect.AddCookie(&http.Cookie{Name: sessionCookie, Value: env.session})
	redirectConfirm := httptest.NewRecorder()
	env.handler.ServeHTTP(redirectConfirm, withRedirect)
	if !strings.Contains(redirectConfirm.Header().Get("Content-Security-Policy"), "form-action 'self' https://app.example.com") {
		t.Fatalf("logout confirm CSP = %q", redirectConfirm.Header().Get("Content-Security-Policy"))
	}
}

func migratedStore(t *testing.T) *store.SQLStore {
	t.Helper()
	dsn := filepath.Join(t.TempDir(), "web.db")
	st, err := store.Open(context.Background(), store.DriverSQLite, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	return st
}
