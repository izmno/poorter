package oauth

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/izmno/poorter/internal/clients"
	"github.com/izmno/poorter/internal/keys"
	"github.com/izmno/poorter/internal/limit"
	"github.com/izmno/poorter/internal/oidc"
	"github.com/izmno/poorter/internal/store"
)

const (
	testAudience  = "https://api.example.com"
	testVerifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	testNonce     = "n-0S6_WzA2Mj"
	testAPIClient = "api"
	testAPISecret = "api-secret"
)

func TestTOK01SuccessfulPublicClientExchange(t *testing.T) {
	for _, tc := range oauthDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			env := newTokenEnv(t, tc.driver, nil)
			code := env.issue(t, "scope="+url.QueryEscape("openid profile"), "nonce="+testNonce)
			rec := env.post(t, publicTokenForm(code, testVerifier))
			assertTokenOK(t, rec)
			body := decodeTokenBody(t, rec)
			if body["token_type"] != "Bearer" {
				t.Fatalf("token_type = %v", body["token_type"])
			}
			if body["access_token"] == "" || body["access_token"] == nil {
				t.Fatal("missing access_token")
			}
			if body["scope"] != "openid profile" {
				t.Fatalf("scope = %v", body["scope"])
			}
			if _, ok := body["expires_in"]; !ok {
				t.Fatal("missing expires_in")
			}
		})
	}
}

func TestTOK02ConfidentialClientAuthentication(t *testing.T) {
	env := newTokenEnv(t, store.DriverSQLite, confidentialClients())
	code := env.issueFor(t, testAPIClient, "scope=openid", "nonce="+testNonce)

	okPost := env.post(t, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {testRedirect},
		"client_id":     {testAPIClient},
		"client_secret": {testAPISecret},
		"code_verifier": {testVerifier},
	})
	assertTokenOK(t, okPost)

	code = env.issueFor(t, testAPIClient, "scope=openid", "nonce="+testNonce)
	okBasic := env.postBasic(t, testAPIClient, testAPISecret, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {testRedirect},
		"code_verifier": {testVerifier},
	})
	assertTokenOK(t, okBasic)

	code = env.issueFor(t, testAPIClient, "scope=openid", "nonce="+testNonce)
	bad := env.post(t, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {testRedirect},
		"client_id":     {testAPIClient},
		"client_secret": {"wrong-secret"},
		"code_verifier": {testVerifier},
	})
	assertTokenError(t, bad, http.StatusUnauthorized, "invalid_client")
}

func TestTOK03PublicClientSecretRejected(t *testing.T) {
	env := newTokenEnv(t, store.DriverSQLite, nil)
	code := env.issue(t, "scope=openid", "nonce="+testNonce)
	form := publicTokenForm(code, testVerifier)
	form.Set("client_secret", "anything")
	rec := env.post(t, form)
	assertTokenError(t, rec, http.StatusUnauthorized, "invalid_client")
}

func TestTOK04PKCEVerification(t *testing.T) {
	env := newTokenEnv(t, store.DriverSQLite, nil)
	code := env.issue(t, "scope=openid", "nonce="+testNonce)
	wrong := env.post(t, publicTokenForm(code, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
	assertTokenError(t, wrong, http.StatusBadRequest, "invalid_grant")
	if decodeTokenBody(t, wrong)["access_token"] != nil {
		t.Fatal("wrong verifier issued a token")
	}
	assertTokenOK(t, env.post(t, publicTokenForm(code, testVerifier)))

	code = env.issue(t, "scope=openid", "nonce="+testNonce)
	missing := publicTokenForm(code, testVerifier)
	missing.Del("code_verifier")
	rec := env.post(t, missing)
	assertTokenError(t, rec, http.StatusBadRequest, "invalid_grant")
}

func TestTOK05CodeBoundToClientAndRedirectURI(t *testing.T) {
	env := newTokenEnv(t, store.DriverSQLite, append(publicClients(), clients.Client{
		ID:           "other-app",
		RedirectURIs: []string{testRedirect},
	}))
	code := env.issue(t, "scope=openid", "nonce="+testNonce)
	mismatchRedirect := publicTokenForm(code, testVerifier)
	mismatchRedirect.Set("redirect_uri", "https://app.example.com/other")
	assertTokenError(t, env.post(t, mismatchRedirect), http.StatusBadRequest, "invalid_grant")
	assertTokenOK(t, env.post(t, publicTokenForm(code, testVerifier)))

	code = env.issue(t, "scope=openid", "nonce="+testNonce)
	mismatchClient := publicTokenForm(code, testVerifier)
	mismatchClient.Set("client_id", "other-app")
	assertTokenError(t, env.post(t, mismatchClient), http.StatusBadRequest, "invalid_grant")
}

func TestTOK06ExpiredOrUnknownCode(t *testing.T) {
	issued := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	now := issued
	env := newTokenEnvAt(t, store.DriverSQLite, nil, func() time.Time { return now }, 0)
	code := env.issue(t, "scope=openid", "nonce="+testNonce)
	now = issued.Add(61 * time.Second)
	assertTokenError(t, env.post(t, publicTokenForm(code, testVerifier)), http.StatusBadRequest, "invalid_grant")

	now = issued
	assertTokenError(t, env.post(t, publicTokenForm("unknown-code", testVerifier)), http.StatusBadRequest, "invalid_grant")
}

func TestTOK07AndTOK08ReuseRevokesIssuedTokens(t *testing.T) {
	for _, tc := range oauthDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			env := newTokenEnv(t, tc.driver, nil)
			code := env.issue(t, "scope=openid", "nonce="+testNonce)
			first := env.post(t, publicTokenForm(code, testVerifier))
			assertTokenOK(t, first)
			access := decodeTokenBody(t, first)["access_token"].(string)
			claims := verifyAccessToken(t, env, access)
			jti, _ := claims["jti"].(string)
			if jti == "" {
				t.Fatal("missing jti")
			}

			second := env.post(t, publicTokenForm(code, testVerifier))
			assertTokenError(t, second, http.StatusBadRequest, "invalid_grant")
			revoked, err := env.store.AccessTokenRevoked(context.Background(), jti)
			if err != nil {
				t.Fatal(err)
			}
			if !revoked {
				t.Fatal("replay did not revoke the first access token")
			}
		})
	}
}

func TestTOK09ConcurrentExchanges(t *testing.T) {
	env := newTokenEnv(t, store.DriverSQLite, nil)
	code := env.issue(t, "scope=openid", "nonce="+testNonce)
	form := publicTokenForm(code, testVerifier)

	var wg sync.WaitGroup
	results := make([]*httptest.ResponseRecorder, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i] = env.post(t, form)
		}(i)
	}
	wg.Wait()

	var ok, fail int
	for _, rec := range results {
		switch rec.Code {
		case http.StatusOK:
			ok++
		case http.StatusBadRequest:
			if decodeTokenBody(t, rec)["error"] != "invalid_grant" {
				t.Fatalf("error = %v", decodeTokenBody(t, rec)["error"])
			}
			fail++
		default:
			t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
		}
	}
	if ok > 1 || ok+fail != 2 {
		t.Fatalf("ok=%d fail=%d", ok, fail)
	}
	if ok == 1 && fail != 1 {
		t.Fatalf("ok=%d fail=%d", ok, fail)
	}
}

func TestReplayBetweenConsumeAndStoreRevokesAndFailsFirstExchange(t *testing.T) {
	env := newTokenEnv(t, store.DriverSQLite, nil)
	code := env.issue(t, "scope=openid", "nonce="+testNonce)
	form := publicTokenForm(code, testVerifier)

	started := make(chan struct{})
	release := make(chan struct{})
	env.handler.beforeStoreToken = func() {
		close(started)
		<-release
	}

	firstDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		firstDone <- env.post(t, form)
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("first exchange did not reach the store hook")
	}

	replay := env.post(t, form)
	assertTokenError(t, replay, http.StatusBadRequest, "invalid_grant")
	stored, err := env.store.ListAuthorizationCodes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != 1 || stored[0].RevokedAt.IsZero() {
		t.Fatal("replay did not mark the authorization code revoked")
	}
	close(release)

	var first *httptest.ResponseRecorder
	select {
	case first = <-firstDone:
	case <-time.After(3 * time.Second):
		t.Fatal("first exchange did not finish")
	}
	assertTokenError(t, first, http.StatusBadRequest, "invalid_grant")
	tokens, err := env.store.ListAccessTokens(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(tokens) != 1 || tokens[0].RevokedAt.IsZero() {
		t.Fatal("first exchange left an active access token after replay")
	}
}

func TestTOK10AccessTokenFormat(t *testing.T) {
	env := newTokenEnv(t, store.DriverSQLite, nil)
	code := env.issue(t, "scope="+url.QueryEscape("openid profile"), "nonce="+testNonce)
	rec := env.post(t, publicTokenForm(code, testVerifier))
	assertTokenOK(t, rec)
	access := decodeTokenBody(t, rec)["access_token"].(string)
	header, claims := verifyJWT(t, env, access)
	if header["typ"] != "at+jwt" {
		t.Fatalf("typ = %v", header["typ"])
	}
	if header["alg"] == "" || header["kid"] == "" {
		t.Fatalf("header = %v", header)
	}
	for _, claim := range []string{"iss", "sub", "aud", "exp", "iat", "jti", "client_id", "scope"} {
		if claims[claim] == nil || claims[claim] == "" {
			t.Fatalf("missing claim %s in %v", claim, claims)
		}
	}
	if claims["aud"] != testAudience {
		t.Fatalf("aud = %v, want default audience", claims["aud"])
	}
	if claims["iss"] != testIssuer {
		t.Fatalf("iss = %v", claims["iss"])
	}
	if claims["client_id"] != testClientID {
		t.Fatalf("client_id = %v", claims["client_id"])
	}
}

func TestTOK11AccessTokenLifetime(t *testing.T) {
	env := newTokenEnv(t, store.DriverSQLite, nil)
	code := env.issue(t, "scope=openid", "nonce="+testNonce)
	rec := env.post(t, publicTokenForm(code, testVerifier))
	assertTokenOK(t, rec)
	body := decodeTokenBody(t, rec)
	if body["expires_in"] != float64(600) {
		t.Fatalf("expires_in = %v", body["expires_in"])
	}
	claims := verifyAccessToken(t, env, body["access_token"].(string))
	if claims["exp"].(float64)-claims["iat"].(float64) != 600 {
		t.Fatalf("lifetime = %v", claims["exp"].(float64)-claims["iat"].(float64))
	}

	custom := newTokenEnvAt(t, store.DriverSQLite, nil, nil, 2*time.Minute)
	code = custom.issue(t, "scope=openid", "nonce="+testNonce)
	rec = custom.post(t, publicTokenForm(code, testVerifier))
	assertTokenOK(t, rec)
	body = decodeTokenBody(t, rec)
	if body["expires_in"] != float64(120) {
		t.Fatalf("configured expires_in = %v", body["expires_in"])
	}
}

func TestTOK12IDToken(t *testing.T) {
	authTime := time.Date(2026, 12, 30, 11, 0, 0, 0, time.UTC)
	env := newTokenEnv(t, store.DriverSQLite, nil)
	env.authTime = authTime
	code := env.issue(t, "scope=openid", "nonce="+testNonce)
	rec := env.post(t, publicTokenForm(code, testVerifier))
	assertTokenOK(t, rec)
	body := decodeTokenBody(t, rec)
	idToken, _ := body["id_token"].(string)
	if idToken == "" {
		t.Fatal("missing id_token")
	}
	_, claims := verifyJWT(t, env, idToken)
	if claims["nonce"] != testNonce {
		t.Fatalf("nonce = %v", claims["nonce"])
	}
	if claims["aud"] != testClientID {
		t.Fatalf("aud = %v", claims["aud"])
	}
	if claims["auth_time"] != float64(authTime.Unix()) {
		t.Fatalf("auth_time = %v, want %d", claims["auth_time"], authTime.Unix())
	}
	if claims["at_hash"] == nil || claims["at_hash"] == "" {
		t.Fatal("missing at_hash")
	}
	if claims["iss"] != testIssuer || claims["sub"] == "" || claims["exp"] == nil || claims["iat"] == nil {
		t.Fatalf("id token claims = %v", claims)
	}

	stored, err := env.store.ListAuthorizationCodes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != 1 || !stored[0].AuthTime.Equal(authTime) {
		t.Fatalf("stored auth_time = %v", stored)
	}
}

func TestTOK13MissingOrUnsupportedGrantType(t *testing.T) {
	env := newTokenEnv(t, store.DriverSQLite, nil)
	assertTokenError(t, env.post(t, url.Values{"grant_type": {"password"}}), http.StatusBadRequest, "unsupported_grant_type")
	assertTokenError(t, env.post(t, url.Values{"client_id": {testClientID}}), http.StatusBadRequest, "invalid_request")
}

func TestTOK14NoStoreAndDiscovery(t *testing.T) {
	env := newTokenEnv(t, store.DriverSQLite, nil)
	mux := oidc.New(oidc.Options{Issuer: testIssuer, Keys: env.store})
	if err := mux.Register(oidc.Endpoint{
		Kind:        oidc.Token,
		Path:        "/token",
		Handler:     env.handler,
		GrantTypes:  []string{"authorization_code"},
		AuthMethods: []string{"none", "client_secret_basic", "client_secret_post"},
	}); err != nil {
		t.Fatal(err)
	}

	code := env.issue(t, "scope=openid", "nonce="+testNonce)
	ok := env.postTo(t, mux, publicTokenForm(code, testVerifier))
	assertTokenOK(t, ok)
	if ok.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("success Cache-Control = %q", ok.Header().Get("Cache-Control"))
	}
	fail := env.postTo(t, mux, url.Values{"grant_type": {"password"}})
	assertTokenError(t, fail, http.StatusBadRequest, "unsupported_grant_type")
	if fail.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("failure Cache-Control = %q", fail.Header().Get("Cache-Control"))
	}

	disc := httptest.NewRecorder()
	mux.ServeHTTP(disc, httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil))
	if disc.Code != http.StatusOK {
		t.Fatalf("discovery status = %d", disc.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(disc.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["token_endpoint"] != testIssuer+"/token" {
		t.Fatalf("token_endpoint = %v", body["token_endpoint"])
	}
	assertJSONList(t, body["grant_types_supported"], []string{"authorization_code"})
	assertJSONList(t, body["token_endpoint_auth_methods_supported"], []string{"none", "client_secret_basic", "client_secret_post"})
}

func TestTokenErrorsOmitSecrets(t *testing.T) {
	env := newTokenEnv(t, store.DriverSQLite, confidentialClients())
	code := env.issueFor(t, testAPIClient, "scope=openid", "nonce="+testNonce)
	rec := env.post(t, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {testRedirect},
		"client_id":     {testAPIClient},
		"client_secret": {"wrong-secret"},
		"code_verifier": {testVerifier},
	})
	body := rec.Body.String()
	for _, leak := range []string{code, testVerifier, testAPISecret, "wrong-secret"} {
		if strings.Contains(body, leak) {
			t.Fatalf("error body contained a secret value")
		}
	}
}

func TestFailedGrantLeavesCodeRedeemable(t *testing.T) {
	env := newTokenEnv(t, store.DriverSQLite, nil)
	code := env.issue(t, "scope=openid", "nonce="+testNonce)
	assertTokenError(t, env.post(t, publicTokenForm(code, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")), http.StatusBadRequest, "invalid_grant")
	stored, err := env.store.ListAuthorizationCodes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != 1 || !stored[0].ConsumedAt.IsZero() {
		t.Fatal("failed PKCE consumed the code")
	}
	assertTokenOK(t, env.post(t, publicTokenForm(code, testVerifier)))
}

func TestRedirectURIOptionalWhenAuthorizeOmittedIt(t *testing.T) {
	env := newTokenEnv(t, store.DriverSQLite, nil)
	rec := getAuthorize(t, env.handler, "response_type=code&client_id="+testClientID+"&code_challenge="+testChallenge+"&code_challenge_method=S256&scope=openid&nonce="+testNonce)
	if rec.Code != http.StatusFound {
		t.Fatalf("issue status = %d", rec.Code)
	}
	code := parseLocation(t, rec).Query().Get("code")
	form := publicTokenForm(code, testVerifier)
	form.Del("redirect_uri")
	assertTokenOK(t, env.post(t, form))
}

func TestTokenRateLimitRejectsExcessWithoutClientLookup(t *testing.T) {
	env := newTokenEnv(t, store.DriverSQLite, nil)
	env.handler.tokenGate.Limiter = limit.NewLimiter(1, time.Minute)
	first := env.post(t, url.Values{"grant_type": {"password"}})
	assertTokenError(t, first, http.StatusBadRequest, "unsupported_grant_type")
	second := env.post(t, url.Values{"grant_type": {"password"}, "client_id": {"https://client.example.com/oauth.json"}})
	if second.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d body %s", second.Code, second.Body.String())
	}
	if second.Header().Get("Retry-After") == "" {
		t.Fatal("missing Retry-After")
	}
	if second.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control = %q", second.Header().Get("Cache-Control"))
	}
}

func TestInternalTokenFailureIsServerError(t *testing.T) {
	env := newTokenEnv(t, store.DriverSQLite, nil)
	env.handler.signer = nil
	code := env.issue(t, "scope=openid", "nonce="+testNonce)
	rec := env.post(t, publicTokenForm(code, testVerifier))
	assertTokenError(t, rec, http.StatusInternalServerError, "server_error")
}

func TestPKCEVerifierLengthAndAlphabet(t *testing.T) {
	env := newTokenEnv(t, store.DriverSQLite, nil)
	code := env.issue(t, "scope=openid", "nonce="+testNonce)
	short := env.post(t, publicTokenForm(code, strings.Repeat("A", 42)))
	assertTokenError(t, short, http.StatusBadRequest, "invalid_grant")

	code = env.issue(t, "scope=openid", "nonce="+testNonce)
	bad := env.post(t, publicTokenForm(code, strings.Repeat("A", 42)+"+"))
	assertTokenError(t, bad, http.StatusBadRequest, "invalid_grant")
}

type tokenEnv struct {
	handler  *Handler
	store    *store.SQLStore
	authTime time.Time
	clients  []clients.Client
}

func newTokenEnv(t *testing.T, driver string, list []clients.Client) *tokenEnv {
	t.Helper()
	return newTokenEnvAt(t, driver, list, nil, 0)
}

func newTokenEnvAt(t *testing.T, driver string, list []clients.Client, now func() time.Time, lifetime time.Duration) *tokenEnv {
	t.Helper()
	if list == nil {
		list = publicClients()
	}
	st := migratedOAuthStore(t, driver)
	master := testOAuthMasterKey()
	if _, _, err := keys.Generate(context.Background(), st, master, "rs256"); err != nil {
		t.Fatal(err)
	}
	reg, err := clients.NewRegistry(list)
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := clients.NewResolver(clients.ResolverOptions{Static: reg})
	if err != nil {
		t.Fatal(err)
	}
	env := &tokenEnv{store: st, clients: list}
	opts := Options{
		Issuer:              testIssuer,
		Audience:            testAudience,
		AllowedResources:    testAllowedResources,
		Clients:             resolver,
		Codes:               st,
		Tokens:              st,
		Users:               st,
		IssueGuard:          st,
		Refresh:             st,
		Keys:                st,
		Signer:              keys.NewSigner(st, master),
		AccessTokenLifetime: lifetime,
		Now:                 now,
		AuthorizeRateLimit:  10000,
		SignIn: func(context.Context, *http.Request) (SignInResult, error) {
			return SignInResult{Subject: "user-1", AuthTime: env.authTime}, nil
		},
	}
	env.handler = New(opts)
	return env
}

func (e *tokenEnv) issue(t *testing.T, extra ...string) string {
	t.Helper()
	return e.issueFor(t, testClientID, extra...)
}

func (e *tokenEnv) issueFor(t *testing.T, clientID string, extra ...string) string {
	t.Helper()
	query := validQuery(append([]string{"client_id=" + clientID}, extra...)...)
	rec := getAuthorize(t, e.handler, query)
	if rec.Code != http.StatusFound {
		t.Fatalf("issue status = %d body %s", rec.Code, rec.Body.String())
	}
	code := parseLocation(t, rec).Query().Get("code")
	if code == "" {
		t.Fatal("issued empty code")
	}
	return code
}

func (e *tokenEnv) post(t *testing.T, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	return e.postTo(t, e.handler, form)
}

func (e *tokenEnv) postTo(t *testing.T, h http.Handler, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, tokenPath, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func (e *tokenEnv) postBasic(t *testing.T, id, secret string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, tokenPath, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(id, secret)
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

func publicClients() []clients.Client {
	return []clients.Client{{
		ID:           testClientID,
		RedirectURIs: []string{testRedirect},
	}}
}

func confidentialClients() []clients.Client {
	return []clients.Client{{
		ID:           testAPIClient,
		RedirectURIs: []string{testRedirect},
		Confidential: true,
		SecretEnv:    "POORTER_API_SECRET",
		Secret:       testAPISecret,
	}}
}

func publicTokenForm(code, verifier string) url.Values {
	return url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {testRedirect},
		"client_id":     {testClientID},
		"code_verifier": {verifier},
	}
}

func assertTokenOK(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control = %q", rec.Header().Get("Cache-Control"))
	}
}

func assertTokenError(t *testing.T, rec *httptest.ResponseRecorder, status int, want string) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status = %d body %s, want %d", rec.Code, rec.Body.String(), status)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control = %q", rec.Header().Get("Cache-Control"))
	}
	body := decodeTokenBody(t, rec)
	if body["error"] != want {
		t.Fatalf("error = %v, want %s", body["error"], want)
	}
}

func decodeTokenBody(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("json: %v body %s", err, rec.Body.String())
	}
	return body
}

func verifyAccessToken(t *testing.T, env *tokenEnv, token string) map[string]any {
	t.Helper()
	_, claims := verifyJWT(t, env, token)
	return claims
}

func verifyJWT(t *testing.T, env *tokenEnv, token string) (map[string]any, map[string]any) {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token is not a JWT")
	}
	headerRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	payloadRaw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	var header, claims map[string]any
	if err := json.Unmarshal(headerRaw, &header); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(payloadRaw, &claims); err != nil {
		t.Fatal(err)
	}
	kid, _ := header["kid"].(string)
	records, err := env.store.ListPublishedKeyRecords(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var pub *rsa.PublicKey
	for _, rec := range records {
		if rec.Kid != kid {
			continue
		}
		der, err := base64.StdEncoding.DecodeString(rec.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := x509.ParsePKIXPublicKey(der)
		if err != nil {
			t.Fatal(err)
		}
		var ok bool
		pub, ok = parsed.(*rsa.PublicKey)
		if !ok {
			t.Fatal("published key is not RSA")
		}
	}
	if pub == nil {
		t.Fatalf("no published key for kid %s", kid)
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig); err != nil {
		t.Fatalf("signature: %v", err)
	}
	return header, claims
}

func testOAuthMasterKey() []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 3)
	}
	return key
}

func assertJSONList(t *testing.T, got any, want []string) {
	t.Helper()
	list, ok := got.([]any)
	if !ok {
		t.Fatalf("list = %v", got)
	}
	if len(list) != len(want) {
		t.Fatalf("list = %v, want %v", list, want)
	}
	for i, value := range want {
		if list[i] != value {
			t.Fatalf("list = %v, want %v", list, want)
		}
	}
}
