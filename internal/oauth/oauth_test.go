package oauth

import (
	"context"
	"database/sql"
	"encoding/base64"
	"fmt"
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
	"github.com/izmno/poorter/internal/store"

	_ "github.com/go-mysql-org/go-mysql/driver"
	_ "modernc.org/sqlite"
)

const (
	testIssuer    = "https://auth.example.com"
	testClientID  = "web-app"
	testRedirect  = "https://app.example.com/callback"
	testChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	testResource  = "https://mcp.example.com/mcp"
	testResource2 = "https://mcp2.example.com/mcp"
)

var testAllowedResources = []string{testResource, testResource2}

func TestAUTH01UnknownClientShowsErrorPage(t *testing.T) {
	h, _ := testHandler(t, store.DriverSQLite, true)
	for _, query := range []string{
		"response_type=code&client_id=ghost&redirect_uri=" + url.QueryEscape(testRedirect) + "&code_challenge=" + testChallenge + "&code_challenge_method=S256",
		"response_type=code&redirect_uri=" + url.QueryEscape(testRedirect) + "&code_challenge=" + testChallenge + "&code_challenge_method=S256",
	} {
		rec := getAuthorize(t, h, query)
		assertErrorPage(t, rec)
	}
}

func TestAUTH02InvalidRedirectShowsErrorPage(t *testing.T) {
	h, _ := testHandler(t, store.DriverSQLite, true)
	rec := getAuthorize(t, h, validQuery("redirect_uri="+url.QueryEscape("https://evil.example.com/callback")))
	assertErrorPage(t, rec)

	multi := testHandlerWithClients(t, []clients.Client{{
		ID:           "multi-app",
		RedirectURIs: []string{testRedirect, "https://app.example.com/other"},
	}}, true)
	missing := getAuthorize(t, multi, "response_type=code&client_id=multi-app&code_challenge="+testChallenge+"&code_challenge_method=S256")
	assertErrorPage(t, missing)
}

func TestAUTH03PKCES256Required(t *testing.T) {
	h, _ := testHandler(t, store.DriverSQLite, true)
	plain := getAuthorize(t, h, validQuery("code_challenge_method=plain", "state=xyz"))
	assertRedirectError(t, plain, "invalid_request", "xyz")

	missing := getAuthorize(t, h, "response_type=code&client_id="+testClientID+"&redirect_uri="+url.QueryEscape(testRedirect)+"&code_challenge_method=S256&state=xyz")
	assertRedirectError(t, missing, "invalid_request", "xyz")

	noMethod := getAuthorize(t, h, "response_type=code&client_id="+testClientID+"&redirect_uri="+url.QueryEscape(testRedirect)+"&code_challenge="+testChallenge+"&state=xyz")
	assertRedirectError(t, noMethod, "invalid_request", "xyz")
}

func TestAUTH04MalformedCodeChallengeRefused(t *testing.T) {
	h, _ := testHandler(t, store.DriverSQLite, true)
	short := getAuthorize(t, h, validQuery("code_challenge=short", "state=xyz"))
	assertRedirectError(t, short, "invalid_request", "xyz")

	five := getAuthorize(t, h, validQuery("code_challenge=12345", "state=xyz"))
	assertRedirectError(t, five, "invalid_request", "xyz")
}

func TestAUTH05UnsupportedResponseType(t *testing.T) {
	h, _ := testHandler(t, store.DriverSQLite, true)
	rec := getAuthorize(t, h, validQuery("response_type=token", "state=xyz"))
	assertRedirectError(t, rec, "unsupported_response_type", "xyz")

	missing := getAuthorize(t, h, "client_id="+testClientID+"&redirect_uri="+url.QueryEscape(testRedirect)+"&code_challenge="+testChallenge+"&code_challenge_method=S256&state=xyz")
	assertRedirectError(t, missing, "unsupported_response_type", "xyz")
}

func TestAUTH06OpenIDRequiresNonce(t *testing.T) {
	h, _ := testHandler(t, store.DriverSQLite, true)
	rec := getAuthorize(t, h, validQuery("scope="+url.QueryEscape("openid profile"), "state=xyz"))
	assertRedirectError(t, rec, "invalid_request", "xyz")
}

func TestAUTH07UnsupportedScope(t *testing.T) {
	h, _ := testHandler(t, store.DriverSQLite, true)
	rec := getAuthorize(t, h, validQuery("scope="+url.QueryEscape("openid admin"), "nonce=n-1", "state=xyz"))
	assertRedirectError(t, rec, "invalid_scope", "xyz")
}

func TestAUTH08ErrorRedirectsCarryDetails(t *testing.T) {
	h, _ := testHandler(t, store.DriverSQLite, true)
	rec := getAuthorize(t, h, "response_type=code&client_id="+testClientID+"&redirect_uri="+url.QueryEscape(testRedirect)+"&code_challenge_method=S256&state=xyz")
	assertRedirectError(t, rec, "invalid_request", "xyz")
	loc := parseLocation(t, rec)
	if loc.Query().Get("error_description") == "" {
		t.Fatal("error_description is empty")
	}
}

func TestAUTH09CodeIssuedAfterSignIn(t *testing.T) {
	for _, tc := range oauthDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			h, st := testHandler(t, tc.driver, true)
			rec := getAuthorize(t, h, validQuery("state=xyz", "resource="+url.QueryEscape(testResource), "scope=openid", "nonce=n-1"))
			if rec.Code != http.StatusFound {
				t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
			}
			loc := parseLocation(t, rec)
			if !strings.HasPrefix(rec.Header().Get("Location"), testRedirect+"?") {
				t.Fatalf("Location = %q", rec.Header().Get("Location"))
			}
			code := loc.Query().Get("code")
			if code == "" {
				t.Fatal("missing code")
			}
			if loc.Query().Get("state") != "xyz" {
				t.Fatalf("state = %q", loc.Query().Get("state"))
			}
			if loc.Query().Get("iss") != testIssuer {
				t.Fatalf("iss = %q", loc.Query().Get("iss"))
			}
			stored, err := st.ListAuthorizationCodes(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(stored) != 1 {
				t.Fatalf("stored = %d", len(stored))
			}
			if stored[0].ClientID != testClientID || stored[0].RedirectURI != testRedirect || stored[0].CodeChallenge != testChallenge {
				t.Fatalf("binding = %+v", stored[0])
			}
			gotResources := DecodeResources(stored[0].Resource)
			if len(gotResources) != 1 || gotResources[0] != testResource {
				t.Fatalf("stored resources = %v", gotResources)
			}
			if stored[0].CodeHash == code || stored[0].CodeHash != HashCode(code) {
				t.Fatal("stored hash does not match the issued code")
			}
		})
	}
}

func TestAUTH10CodeLifetime60Seconds(t *testing.T) {
	for _, tc := range oauthDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			issued := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
			now := issued
			h, st := testHandlerAt(t, tc.driver, true, func() time.Time { return now })

			now = issued
			first := issueCode(t, h, "state=life")
			now = issued.Add(59 * time.Second)
			if _, err := Consume(context.Background(), st, first, now); err != nil {
				t.Fatalf("code at 59s: %v", err)
			}

			now = issued
			second := issueCode(t, h, "state=life")
			now = issued.Add(61 * time.Second)
			if _, err := Consume(context.Background(), st, second, now); err == nil {
				t.Fatal("code at 61s was accepted")
			}
		})
	}
}

func TestAUTH11CodesStoredAsHashes(t *testing.T) {
	for _, tc := range oauthDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			h, st := testHandler(t, tc.driver, true)
			code := issueCode(t, h, "state=hash")
			values, err := st.AuthorizationCodeColumnValues(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(values) == 0 {
				t.Fatal("no stored code records")
			}
			for _, value := range values {
				if strings.Contains(value, code) {
					t.Fatal("stored record contained the issued code")
				}
			}
		})
	}
}

func TestAUTH12CodesUnguessableAndUnique(t *testing.T) {
	h, _ := testHandler(t, store.DriverSQLite, true)
	seen := make(map[string]struct{}, 1000)
	var mu sync.Mutex
	var wg sync.WaitGroup
	codes := make([]string, 1000)
	errs := make(chan error, 1000)
	for i := 0; i < 1000; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			rec := getAuthorize(t, h, validQuery(fmt.Sprintf("state=%d", i)))
			if rec.Code != http.StatusFound {
				errs <- fmt.Errorf("issue status = %d", rec.Code)
				return
			}
			loc, err := url.Parse(rec.Header().Get("Location"))
			if err != nil {
				errs <- err
				return
			}
			code := loc.Query().Get("code")
			if code == "" {
				errs <- fmt.Errorf("issued empty code")
				return
			}
			mu.Lock()
			codes[i] = code
			mu.Unlock()
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, code := range codes {
		if _, dup := seen[code]; dup {
			t.Fatal("repeated authorization code")
		}
		seen[code] = struct{}{}
		raw, err := base64.RawURLEncoding.DecodeString(code)
		if err != nil {
			t.Fatalf("code encoding: %v", err)
		}
		if len(raw)*8 < 128 {
			t.Fatalf("code entropy bits = %d", len(raw)*8)
		}
	}
}

func TestValidRequestWithoutSignInIssuesNoCode(t *testing.T) {
	h, st := testHandler(t, store.DriverSQLite, false)
	rec := getAuthorize(t, h, validQuery("state=xyz"))
	assertErrorPage(t, rec)
	stored, err := st.ListAuthorizationCodes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != 0 {
		t.Fatal("code issued without sign-in")
	}
}

func TestSingleRegisteredRedirectURIAcceptedWhenMissing(t *testing.T) {
	h, _ := testHandler(t, store.DriverSQLite, true)
	rec := getAuthorize(t, h, "response_type=code&client_id="+testClientID+"&code_challenge="+testChallenge+"&code_challenge_method=S256&state=xyz")
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d", rec.Code)
	}
	if parseLocation(t, rec).Query().Get("code") == "" {
		t.Fatal("missing code")
	}
}

func TestStateEchoedUnchanged(t *testing.T) {
	h, _ := testHandler(t, store.DriverSQLite, true)
	state := "a b&c=d"
	rec := getAuthorize(t, h, validQuery("state="+url.QueryEscape(state)))
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d", rec.Code)
	}
	if parseLocation(t, rec).Query().Get("state") != state {
		t.Fatalf("state = %q", parseLocation(t, rec).Query().Get("state"))
	}
}

func TestReplayRevokesConsumedCode(t *testing.T) {
	for _, tc := range oauthDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			h, st := testHandler(t, tc.driver, true)
			code := issueCode(t, h, "state=replay")
			now := time.Now().UTC()
			if _, err := Consume(context.Background(), st, code, now); err != nil {
				t.Fatal(err)
			}
			if _, err := Consume(context.Background(), st, code, now); err != store.ErrAuthorizationCodeReplay {
				t.Fatalf("replay err = %v", err)
			}
			stored, err := st.ListAuthorizationCodes(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(stored) != 1 || stored[0].RevokedAt.IsZero() {
				t.Fatal("replay did not revoke the code")
			}
		})
	}
}

func TestConcurrentConsumeAcceptsOnce(t *testing.T) {
	h, st := testHandler(t, store.DriverSQLite, true)
	code := issueCode(t, h, "state=once")
	now := time.Now().UTC()
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := Consume(context.Background(), st, code, now)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	var ok, replay int
	for err := range errs {
		switch err {
		case nil:
			ok++
		case store.ErrAuthorizationCodeReplay:
			replay++
		default:
			t.Fatalf("consume err = %v", err)
		}
	}
	if ok != 1 || replay != 1 {
		t.Fatalf("ok=%d replay=%d", ok, replay)
	}
}

func TestErrorPageClickjackingAndNoStore(t *testing.T) {
	h, _ := testHandler(t, store.DriverSQLite, true)
	rec := getAuthorize(t, h, validQuery("client_id=ghost"))
	assertErrorPage(t, rec)
	if rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("X-Frame-Options = %q", rec.Header().Get("X-Frame-Options"))
	}
	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatalf("CSP = %q", rec.Header().Get("Content-Security-Policy"))
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control = %q", rec.Header().Get("Cache-Control"))
	}
}

func TestAuthorizeIgnoresForgedHost(t *testing.T) {
	h, _ := testHandler(t, store.DriverSQLite, true)
	req := httptest.NewRequest(http.MethodGet, authorizePath+"?"+validQuery("state=xyz"), nil)
	req.Host = "evil.example.com"
	req.Header.Set("X-Forwarded-Host", "evil.example.com")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d", rec.Code)
	}
	if parseLocation(t, rec).Query().Get("iss") != testIssuer {
		t.Fatalf("iss = %q", parseLocation(t, rec).Query().Get("iss"))
	}
}

func TestErrorResponsesContainNoCode(t *testing.T) {
	h, _ := testHandler(t, store.DriverSQLite, true)
	code := issueCode(t, h, "state=keep")
	rec := getAuthorize(t, h, validQuery("client_id=ghost"))
	if strings.Contains(rec.Body.String(), code) || strings.Contains(rec.Header().Get("Location"), code) {
		t.Fatal("error page contained a code")
	}
}

func TestUnsupportedMethod(t *testing.T) {
	h, _ := testHandler(t, store.DriverSQLite, true)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, authorizePath, nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d", rec.Code)
	}
}

func testHandler(t *testing.T, driver string, signIn bool) (*Handler, *store.SQLStore) {
	t.Helper()
	return testHandlerAt(t, driver, signIn, nil)
}

func testHandlerAt(t *testing.T, driver string, signIn bool, now func() time.Time) (*Handler, *store.SQLStore) {
	t.Helper()
	st := migratedOAuthStore(t, driver)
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
	opts := Options{
		Issuer:             testIssuer,
		Audience:           "https://api.example.com",
		AllowedResources:   testAllowedResources,
		Clients:            resolver,
		Codes:              st,
		Now:                now,
		AuthorizeRateLimit: 10000,
	}
	if signIn {
		opts.SignIn = func(context.Context, *http.Request) (SignInResult, error) {
			return SignInResult{Subject: "user-1"}, nil
		}
	}
	return New(opts), st
}

func testHandlerWithClients(t *testing.T, list []clients.Client, signIn bool) *Handler {
	t.Helper()
	st := migratedOAuthStore(t, store.DriverSQLite)
	reg, err := clients.NewRegistry(list)
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := clients.NewResolver(clients.ResolverOptions{Static: reg})
	if err != nil {
		t.Fatal(err)
	}
	opts := Options{Issuer: testIssuer, AllowedResources: testAllowedResources, Clients: resolver, Codes: st, AuthorizeRateLimit: 10000}
	if signIn {
		opts.SignIn = func(context.Context, *http.Request) (SignInResult, error) {
			return SignInResult{Subject: "user-1"}, nil
		}
	}
	return New(opts)
}

func migratedOAuthStore(t *testing.T, driver string) *store.SQLStore {
	t.Helper()
	dsn := filepath.Join(t.TempDir(), "oauth.db")
	if driver == store.DriverMySQL {
		dsn = newOAuthMySQLDatabase(t)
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

type oauthDSN struct {
	driver string
}

func oauthDSNs(t *testing.T) []oauthDSN {
	t.Helper()
	return []oauthDSN{{driver: store.DriverSQLite}, {driver: store.DriverMySQL}}
}

func newOAuthMySQLDatabase(t *testing.T) string {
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
	name := fmt.Sprintf("poorter_oauth_%d", time.Now().UnixNano())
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

func validQuery(overrides ...string) string {
	values := url.Values{}
	values.Set("response_type", "code")
	values.Set("client_id", testClientID)
	values.Set("redirect_uri", testRedirect)
	values.Set("code_challenge", testChallenge)
	values.Set("code_challenge_method", "S256")
	for _, override := range overrides {
		key, value, ok := strings.Cut(override, "=")
		if !ok {
			continue
		}
		decoded, err := url.QueryUnescape(value)
		if err != nil {
			decoded = value
		}
		values.Set(key, decoded)
	}
	return values.Encode()
}

func getAuthorize(t *testing.T, h http.Handler, query string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, authorizePath+"?"+query, nil))
	return rec
}

func issueCode(t *testing.T, h http.Handler, extra string) string {
	t.Helper()
	rec := getAuthorize(t, h, validQuery(extra))
	if rec.Code != http.StatusFound {
		t.Fatalf("issue status = %d body %s", rec.Code, rec.Body.String())
	}
	code := parseLocation(t, rec).Query().Get("code")
	if code == "" {
		t.Fatal("issued empty code")
	}
	return code
}

func parseLocation(t *testing.T, rec *httptest.ResponseRecorder) *url.URL {
	t.Helper()
	loc := rec.Header().Get("Location")
	if loc == "" {
		t.Fatal("missing Location")
	}
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestInvalidResourceRejected(t *testing.T) {
	h, st := testHandler(t, store.DriverSQLite, true)
	for _, resource := range []string{
		"not-a-uri",
		"javascript:alert(1)",
		"https://mcp.example.com/mcp#frag",
		"http://mcp.example.com/mcp",
		"https://user:pass@mcp.example.com/mcp",
	} {
		rec := getAuthorize(t, h, validQuery("state=xyz", "resource="+url.QueryEscape(resource)))
		assertRedirectError(t, rec, "invalid_target", "xyz")
		if parseLocation(t, rec).Query().Get("code") != "" {
			t.Fatal("invalid resource issued a code")
		}
	}
	stored, err := st.ListAuthorizationCodes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != 0 {
		t.Fatal("invalid resource stored a code")
	}
}

func TestValidHTTPSResourceAcceptedAndStored(t *testing.T) {
	h, st := testHandler(t, store.DriverSQLite, true)
	rec := getAuthorize(t, h, validQuery("state=xyz", "resource="+url.QueryEscape(testResource)))
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d", rec.Code)
	}
	if parseLocation(t, rec).Query().Get("code") == "" {
		t.Fatal("missing code")
	}
	stored, err := st.ListAuthorizationCodes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != 1 {
		t.Fatalf("stored = %d", len(stored))
	}
	got := DecodeResources(stored[0].Resource)
	if len(got) != 1 || got[0] != testResource {
		t.Fatalf("stored resources = %v", got)
	}
}

func TestUnsupportedResponseModeRejected(t *testing.T) {
	h, _ := testHandler(t, store.DriverSQLite, true)
	for _, mode := range []string{"fragment", "form_post", "bogus"} {
		rec := getAuthorize(t, h, validQuery("state=xyz", "response_mode="+mode))
		assertRedirectError(t, rec, "invalid_request", "xyz")
	}
	ok := getAuthorize(t, h, validQuery("state=xyz", "response_mode=query"))
	if ok.Code != http.StatusFound || parseLocation(t, ok).Query().Get("code") == "" {
		t.Fatalf("query response_mode status = %d", ok.Code)
	}
}

func TestCodeChallengeRejectsNonBase64URL(t *testing.T) {
	h, _ := testHandler(t, store.DriverSQLite, true)
	dot := strings.Repeat("A", 42) + "."
	tilde := strings.Repeat("A", 42) + "~"
	for _, challenge := range []string{dot, tilde} {
		rec := getAuthorize(t, h, validQuery("state=xyz", "code_challenge="+challenge))
		assertRedirectError(t, rec, "invalid_request", "xyz")
	}
}

func TestNonceLengthCapped(t *testing.T) {
	h, st := testHandler(t, store.DriverSQLite, true)
	nonce := strings.Repeat("n", 513)
	rec := getAuthorize(t, h, validQuery("state=xyz", "scope=openid", "nonce="+nonce))
	assertRedirectError(t, rec, "invalid_request", "xyz")
	stored, err := st.ListAuthorizationCodes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != 0 {
		t.Fatal("overlong nonce stored a code")
	}
}

func assertErrorPage(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
	if rec.Header().Get("Location") != "" {
		t.Fatalf("error page redirected to %q", rec.Header().Get("Location"))
	}
}

func assertRedirectError(t *testing.T, rec *httptest.ResponseRecorder, wantError, state string) {
	t.Helper()
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
	}
	loc := rec.Header().Get("Location")
	if !strings.HasPrefix(loc, testRedirect+"?") {
		t.Fatalf("Location = %q", loc)
	}
	parsed := parseLocation(t, rec)
	if parsed.Query().Get("error") != wantError {
		t.Fatalf("error = %q, want %s", parsed.Query().Get("error"), wantError)
	}
	if state != "" && parsed.Query().Get("state") != state {
		t.Fatalf("state = %q, want %s", parsed.Query().Get("state"), state)
	}
	if parsed.Query().Get("iss") != testIssuer {
		t.Fatalf("iss = %q", parsed.Query().Get("iss"))
	}
}
