package clients_test

import (
	"context"
	"database/sql"
	"encoding/json"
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
	"github.com/izmno/poorter/internal/consent"
	"github.com/izmno/poorter/internal/keys"
	"github.com/izmno/poorter/internal/oauth"
	"github.com/izmno/poorter/internal/oidc"
	"github.com/izmno/poorter/internal/store"

	_ "github.com/go-mysql-org/go-mysql/driver"
	_ "modernc.org/sqlite"
)

const (
	flowIssuer    = "https://auth.example.com"
	flowLoopback  = "http://127.0.0.1/callback"
	flowChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	flowVerifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	flowResource  = "https://mcp.example.com/mcp"
	flowLogoutURI = "http://127.0.0.1/signed-out"
)

func TestDCR08ExpiredAuthorizeShowsErrorPage(t *testing.T) {
	for _, driver := range []string{store.DriverSQLite, store.DriverMySQL} {
		t.Run(driver, func(t *testing.T) {
			env := startFlow(t, driver)
			id := env.register(t, `{"client_name":"Example","redirect_uris":["http://127.0.0.1/callback"],"token_endpoint_auth_method":"none"}`)
			env.clock.Advance(31 * 24 * time.Hour)
			rec := env.authorize(t, id)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
			}
			if rec.Header().Get("Location") != "" {
				t.Fatalf("expired authorize redirected to %q", rec.Header().Get("Location"))
			}
			if !strings.Contains(rec.Body.String(), "cannot be completed") {
				t.Fatalf("missing error page: %s", rec.Body.String())
			}
		})
	}
}

func TestDCR12RegisteredClientsAlwaysSeeConsent(t *testing.T) {
	for _, driver := range []string{store.DriverSQLite, store.DriverMySQL} {
		t.Run(driver, func(t *testing.T) {
			env := startFlow(t, driver)
			id := env.register(t, `{"client_name":"Example","redirect_uris":["http://127.0.0.1/callback"],"token_endpoint_auth_method":"none"}`)
			rec := env.authorize(t, id)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
			}
			if rec.Header().Get("Location") != "" {
				t.Fatalf("registered client skipped consent: %q", rec.Header().Get("Location"))
			}
			if !strings.Contains(rec.Body.String(), `action="/consent"`) {
				t.Fatalf("consent page missing: %s", rec.Body.String())
			}
		})
	}
}

func TestDCR11MetadataOmitsRegistrationEndpointWhenDisabled(t *testing.T) {
	assertRegistrationEndpoint(t, false)
}

func TestDCR13MetadataListsRegistrationEndpoint(t *testing.T) {
	assertRegistrationEndpoint(t, true)
}

func TestDCRAuthorizeRejectsClientWithoutAuthorizationCodeGrant(t *testing.T) {
	env := startFlow(t, store.DriverSQLite)
	id := env.register(t, `{"client_name":"Example","redirect_uris":["http://127.0.0.1/callback"],"token_endpoint_auth_method":"none","grant_types":["refresh_token"]}`)
	rec := env.authorize(t, id)
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
	}
	if got := mustQuery(t, rec.Header().Get("Location")).Get("error"); got != "unauthorized_client" {
		t.Fatalf("error = %q", got)
	}
}

func TestDCRTokenRejectsUnregisteredGrant(t *testing.T) {
	env := startFlow(t, store.DriverSQLite)
	id := env.register(t, `{"client_name":"Example","redirect_uris":["http://127.0.0.1/callback"],"token_endpoint_auth_method":"none","grant_types":["authorization_code"]}`)
	page := env.authorize(t, id)
	if page.Code != http.StatusOK {
		t.Fatalf("consent status = %d body %s", page.Code, page.Body.String())
	}
	form := consentForm(t, page.Body.String())
	form.Set("decision", "approve")
	approved := env.postConsent(t, form)
	if approved.Code != http.StatusFound {
		t.Fatalf("approve status = %d body %s", approved.Code, approved.Body.String())
	}
	code := mustQuery(t, approved.Header().Get("Location")).Get("code")
	tokenRec := env.postForm(t, "/token", url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {flowLoopback},
		"client_id":     {id},
		"code_verifier": {flowVerifier},
	})
	if tokenRec.Code != http.StatusOK {
		t.Fatalf("token status = %d body %s", tokenRec.Code, tokenRec.Body.String())
	}
	tokenBody := decodeMap(t, tokenRec)
	if tokenBody["access_token"] == nil || tokenBody["access_token"] == "" {
		t.Fatal("missing access_token")
	}
	if tokenBody["id_token"] == nil || tokenBody["id_token"] == "" {
		t.Fatal("missing id_token")
	}
	if _, ok := tokenBody["refresh_token"]; ok {
		t.Fatal("refresh_token issued for a client that is not registered for refresh_token")
	}
}

func TestDCROfflineAccessOmitsRefreshWithoutGrant(t *testing.T) {
	env := startFlow(t, store.DriverSQLite)
	id := env.register(t, `{"client_name":"Example","redirect_uris":["http://127.0.0.1/callback"],"token_endpoint_auth_method":"none","grant_types":["authorization_code"]}`)
	page := env.authorize(t, id)
	if page.Code != http.StatusOK {
		t.Fatalf("consent status = %d body %s", page.Code, page.Body.String())
	}
	form := consentForm(t, page.Body.String())
	form.Set("decision", "approve")
	approved := env.postConsent(t, form)
	if approved.Code != http.StatusFound {
		t.Fatalf("approve status = %d body %s", approved.Code, approved.Body.String())
	}
	code := mustQuery(t, approved.Header().Get("Location")).Get("code")
	tokenRec := env.postForm(t, "/token", url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {flowLoopback},
		"client_id":     {id},
		"code_verifier": {flowVerifier},
	})
	if tokenRec.Code != http.StatusOK {
		t.Fatalf("token status = %d body %s", tokenRec.Code, tokenRec.Body.String())
	}
	body := decodeMap(t, tokenRec)
	if body["access_token"] == nil || body["access_token"] == "" {
		t.Fatal("missing access_token")
	}
	if body["id_token"] == nil || body["id_token"] == "" {
		t.Fatal("missing id_token")
	}
	if _, ok := body["refresh_token"]; ok {
		t.Fatal("offline_access issued a refresh token without the refresh_token grant")
	}
}

func TestDCRRegisteredClientNameEscapedOnConsentPage(t *testing.T) {
	env := startFlow(t, store.DriverSQLite)
	id := env.register(t, `{"client_name":"<script>alert(1)</script>","redirect_uris":["http://127.0.0.1/callback"],"token_endpoint_auth_method":"none"}`)
	rec := env.authorize(t, id)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if strings.Contains(body, "<script>alert(1)</script>") {
		t.Fatal("registered client name was not escaped")
	}
	if !strings.Contains(body, html.EscapeString("<script>alert(1)</script>")) {
		t.Fatalf("escaped name missing: %s", body)
	}
}

func TestDCRRegisteredClientTokenRefreshRevokeAndLogout(t *testing.T) {
	for _, driver := range []string{store.DriverSQLite, store.DriverMySQL} {
		t.Run(driver, func(t *testing.T) {
			env := startFlow(t, driver)
			id := env.register(t, `{"client_name":"Example","redirect_uris":["http://127.0.0.1/callback"],"post_logout_redirect_uris":["http://127.0.0.1/signed-out"],"token_endpoint_auth_method":"none","grant_types":["authorization_code","refresh_token"],"response_types":["code"]}`)
			page := env.authorize(t, id)
			if page.Code != http.StatusOK {
				t.Fatalf("consent status = %d body %s", page.Code, page.Body.String())
			}
			form := consentForm(t, page.Body.String())
			form.Set("decision", "approve")
			approved := env.postConsent(t, form)
			if approved.Code != http.StatusFound {
				t.Fatalf("approve status = %d body %s", approved.Code, approved.Body.String())
			}
			code := mustQuery(t, approved.Header().Get("Location")).Get("code")
			if code == "" {
				t.Fatal("approve did not issue a code")
			}

			tokenRec := env.postForm(t, "/token", url.Values{
				"grant_type":    {"authorization_code"},
				"code":          {code},
				"redirect_uri":  {flowLoopback},
				"client_id":     {id},
				"code_verifier": {flowVerifier},
			})
			if tokenRec.Code != http.StatusOK {
				t.Fatalf("token status = %d body %s", tokenRec.Code, tokenRec.Body.String())
			}
			tokenBody := decodeMap(t, tokenRec)
			refresh, _ := tokenBody["refresh_token"].(string)
			if refresh == "" {
				t.Fatal("missing refresh_token")
			}
			idToken, _ := tokenBody["id_token"].(string)

			refreshRec := env.postForm(t, "/token", url.Values{
				"grant_type":    {"refresh_token"},
				"refresh_token": {refresh},
				"client_id":     {id},
			})
			if refreshRec.Code != http.StatusOK {
				t.Fatalf("refresh status = %d body %s", refreshRec.Code, refreshRec.Body.String())
			}
			nextRefresh, _ := decodeMap(t, refreshRec)["refresh_token"].(string)
			if nextRefresh == "" {
				t.Fatal("refresh did not rotate")
			}

			revokeRec := env.postForm(t, "/revoke", url.Values{
				"token":     {nextRefresh},
				"client_id": {id},
			})
			if revokeRec.Code != http.StatusOK {
				t.Fatalf("revoke status = %d body %s", revokeRec.Code, revokeRec.Body.String())
			}

			logoutQ := url.Values{
				"client_id":                {id},
				"post_logout_redirect_uri": {flowLogoutURI},
				"state":                    {"xyz"},
			}
			if idToken != "" {
				logoutQ.Set("id_token_hint", idToken)
			}
			logoutReq := httptest.NewRequest(http.MethodGet, "/logout?"+logoutQ.Encode(), nil)
			logoutRec := httptest.NewRecorder()
			env.mux.ServeHTTP(logoutRec, logoutReq)
			if logoutRec.Code != http.StatusFound {
				t.Fatalf("logout status = %d body %s", logoutRec.Code, logoutRec.Body.String())
			}
			if got := logoutRec.Header().Get("Location"); got != flowLogoutURI+"?state=xyz" {
				t.Fatalf("logout Location = %q", got)
			}

			got, err := env.store.GetRegisteredClient(context.Background(), id)
			if err != nil {
				t.Fatal(err)
			}
			if !got.LastUsedAt.After(got.IssuedAt) && !got.LastUsedAt.Equal(env.clock.Now()) {
				t.Fatalf("successful token issuance did not record use: issued %v used %v", got.IssuedAt, got.LastUsedAt)
			}
		})
	}
}

type flowClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *flowClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *flowClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type flowEnv struct {
	store   *store.SQLStore
	clock   *flowClock
	mux     http.Handler
	session string
}

func startFlow(t *testing.T, driver string) *flowEnv {
	t.Helper()
	st := migratedFlowStore(t, driver)
	clock := &flowClock{now: time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)}
	policy := clients.DCRPolicy{Enabled: true, EnabledSet: true, RateLimit: 1000, RateLimitSet: true}
	handler := clients.NewRegistrationHandler(clients.RegistrationOptions{
		Policy: policy,
		Store:  st,
		Now:    clock.Now,
	})
	resolver, err := clients.NewResolver(clients.ResolverOptions{
		Registered: st,
		DCR:        policy,
		Clock:      clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	master := make([]byte, 32)
	for i := range master {
		master[i] = byte(i + 3)
	}
	if _, _, err := keys.Generate(context.Background(), st, master, "rs256"); err != nil {
		t.Fatal(err)
	}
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
	consentHandler := consent.New(consent.Options{
		Issuer:   flowIssuer,
		Requests: st,
		Sessions: st,
		Users:    st,
		Clients:  resolver,
		Now:      clock.Now,
	})
	oauthHandler := oauth.New(oauth.Options{
		Issuer:           flowIssuer,
		AllowedResources: []string{flowResource},
		Clients:          resolver,
		Codes:            st,
		Tokens:           st,
		Users:            st,
		IssueGuard:       st,
		Refresh:          st,
		Keys:             st,
		Signer:           keys.NewSigner(st, master),
		Sessions:         st,
		StartConsent:     consentHandler.StartConsent,
		Now:              clock.Now,
		SignIn: func(context.Context, *http.Request) (oauth.SignInResult, error) {
			return oauth.SignInResult{Subject: user.ID, AuthTime: clock.Now()}, nil
		},
	})
	consentHandler.SetFinisher(oauthHandler)
	mux := http.NewServeMux()
	mux.Handle("/register", handler)
	mux.Handle("/authorize", oauthHandler)
	mux.Handle("/consent", consentHandler)
	mux.Handle("/token", oauthHandler)
	mux.Handle("/revoke", oauthHandler)
	mux.Handle("/logout", oauthHandler)
	return &flowEnv{store: st, clock: clock, mux: mux, session: sessionID}
}

func (e *flowEnv) register(t *testing.T, body string) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/register", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("register status = %d body %s", rec.Code, rec.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	id, _ := payload["client_id"].(string)
	if id == "" {
		t.Fatal("missing client_id")
	}
	return id
}

func (e *flowEnv) authorize(t *testing.T, clientID string) *httptest.ResponseRecorder {
	t.Helper()
	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", clientID)
	q.Set("redirect_uri", flowLoopback)
	q.Set("code_challenge", flowChallenge)
	q.Set("code_challenge_method", "S256")
	q.Set("scope", "openid offline_access")
	q.Set("nonce", "n-1")
	q.Set("resource", flowResource)
	q.Set("state", "xyz")
	req := httptest.NewRequest(http.MethodGet, "/authorize?"+q.Encode(), nil)
	req.AddCookie(&http.Cookie{Name: "__Host-poorter_session", Value: e.session})
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	return rec
}

func (e *flowEnv) postConsent(t *testing.T, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/consent", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", flowIssuer)
	req.AddCookie(&http.Cookie{Name: "__Host-poorter_session", Value: e.session})
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	return rec
}

func (e *flowEnv) postForm(t *testing.T, path string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	return rec
}

func consentForm(t *testing.T, body string) url.Values {
	t.Helper()
	form := url.Values{}
	for _, key := range []string{"consent_request", "csrf_token", "client_id", "redirect_uri", "scope", "resource", "code_challenge"} {
		form.Set(key, hiddenField(t, body, key))
	}
	return form
}

func hiddenField(t *testing.T, body, name string) string {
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

func mustQuery(t *testing.T, raw string) url.Values {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u.Query()
}

func decodeMap(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode %q: %v", rec.Body.String(), err)
	}
	return body
}

func assertRegistrationEndpoint(t *testing.T, enabled bool) {
	t.Helper()
	h := oidc.New(oidc.Options{Issuer: flowIssuer})
	if enabled {
		if err := h.Register(oidc.Endpoint{
			Kind:    oidc.Registration,
			Path:    "/register",
			Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}),
		}); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/.well-known/oauth-authorization-server", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	got, present := body["registration_endpoint"]
	if enabled {
		if got != flowIssuer+"/register" {
			t.Fatalf("registration_endpoint = %v", got)
		}
		return
	}
	if present {
		t.Fatalf("metadata listed registration_endpoint %v while DCR is disabled", got)
	}
}

func migratedFlowStore(t *testing.T, driver string) *store.SQLStore {
	t.Helper()
	dsn := filepath.Join(t.TempDir(), "dcr-flow.db")
	if driver == store.DriverMySQL {
		dsn = newFlowMySQLDatabase(t)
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

func newFlowMySQLDatabase(t *testing.T) string {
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
	name := fmt.Sprintf("poorter_dcr_flow_%d", time.Now().UnixNano())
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
