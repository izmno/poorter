package oauth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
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
	"github.com/izmno/poorter/internal/limit"
	"github.com/izmno/poorter/internal/oidc"
	"github.com/izmno/poorter/internal/store"
)

func TestREV01RevokingRefreshTokenRevokesGrant(t *testing.T) {
	for _, tc := range oauthDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			env := newTokenEnv(t, tc.driver, nil)
			first := exchangeOffline(t, env)
			r1 := first["refresh_token"].(string)
			access1 := first["access_token"].(string)
			jti1, _ := verifyAccessToken(t, env, access1)["jti"].(string)

			rotated := env.post(t, refreshForm(r1, testClientID, ""))
			assertTokenOK(t, rotated)
			second := decodeTokenBody(t, rotated)
			r2 := second["refresh_token"].(string)
			access2 := second["access_token"].(string)
			jti2, _ := verifyAccessToken(t, env, access2)["jti"].(string)

			rec := env.revoke(t, revokeForm(r1, testClientID, ""))
			assertRevokeOK(t, rec)

			assertTokenError(t, env.post(t, refreshForm(r1, testClientID, "")), http.StatusBadRequest, "invalid_grant")
			assertTokenError(t, env.post(t, refreshForm(r2, testClientID, "")), http.StatusBadRequest, "invalid_grant")
			assertAccessRevoked(t, env, jti1)
			assertAccessRevoked(t, env, jti2)
		})
	}
}

func TestREV02ClientAuthentication(t *testing.T) {
	env := newTokenEnv(t, store.DriverSQLite, confidentialClients())
	code := env.issueFor(t, testAPIClient, "scope="+url.QueryEscape("openid offline_access"), "nonce="+testNonce)
	issued := env.post(t, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {testRedirect},
		"client_id":     {testAPIClient},
		"client_secret": {testAPISecret},
		"code_verifier": {testVerifier},
	})
	assertTokenOK(t, issued)
	r1 := decodeTokenBody(t, issued)["refresh_token"].(string)

	bad := env.revoke(t, url.Values{
		"token":         {r1},
		"client_id":     {testAPIClient},
		"client_secret": {"wrong-secret"},
	})
	assertTokenError(t, bad, http.StatusUnauthorized, "invalid_client")

	missing := env.revoke(t, url.Values{
		"token":     {r1},
		"client_id": {testAPIClient},
	})
	assertTokenError(t, missing, http.StatusUnauthorized, "invalid_client")

	ok := env.revoke(t, url.Values{
		"token":         {r1},
		"client_id":     {testAPIClient},
		"client_secret": {testAPISecret},
	})
	assertRevokeOK(t, ok)
}

func TestREV03UnknownTokenAnswers200(t *testing.T) {
	for _, tc := range oauthDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			env := newTokenEnv(t, tc.driver, nil)
			rec := env.revoke(t, revokeForm("unknown-value", testClientID, ""))
			assertRevokeOK(t, rec)
		})
	}
}

func TestREV04OnlyOwnTokens(t *testing.T) {
	for _, tc := range oauthDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			env := newTokenEnv(t, tc.driver, append(publicClients(), clients.Client{
				ID:           "other-app",
				RedirectURIs: []string{testRedirect},
			}))
			r1 := exchangeOffline(t, env)["refresh_token"].(string)
			rec := env.revoke(t, revokeForm(r1, "other-app", ""))
			assertRevokeOK(t, rec)
			assertTokenOK(t, env.post(t, refreshForm(r1, testClientID, "")))
		})
	}
}

func TestREV05MissingTokenParameter(t *testing.T) {
	env := newTokenEnv(t, store.DriverSQLite, nil)
	rec := env.revoke(t, url.Values{"client_id": {testClientID}})
	assertTokenError(t, rec, http.StatusBadRequest, "invalid_request")
}

func TestREV06HintDoesNotChangeResult(t *testing.T) {
	for _, tc := range oauthDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			env := newTokenEnv(t, tc.driver, nil)
			r1 := exchangeOffline(t, env)["refresh_token"].(string)
			rec := env.revoke(t, revokeForm(r1, testClientID, "access_token"))
			assertRevokeOK(t, rec)
			assertTokenError(t, env.post(t, refreshForm(r1, testClientID, "")), http.StatusBadRequest, "invalid_grant")

			unknown := env.revoke(t, revokeForm("unknown-value", testClientID, "refresh_token"))
			assertRevokeOK(t, unknown)
		})
	}
}

func TestREV07Idempotent(t *testing.T) {
	for _, tc := range oauthDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			env := newTokenEnv(t, tc.driver, nil)
			r1 := exchangeOffline(t, env)["refresh_token"].(string)
			assertRevokeOK(t, env.revoke(t, revokeForm(r1, testClientID, "")))
			assertRevokeOK(t, env.revoke(t, revokeForm(r1, testClientID, "")))
			assertTokenError(t, env.post(t, refreshForm(r1, testClientID, "")), http.StatusBadRequest, "invalid_grant")
		})
	}
}

func TestREV08NoStoreAndDiscovery(t *testing.T) {
	env := newTokenEnv(t, store.DriverSQLite, nil)
	mux := oidc.New(oidc.Options{Issuer: testIssuer, Keys: env.store})
	if err := mux.Register(oidc.Endpoint{
		Kind:    oidc.Revocation,
		Path:    "/revoke",
		Handler: env.handler,
	}); err != nil {
		t.Fatal(err)
	}

	ok := env.revokeTo(t, mux, revokeForm("unknown-value", testClientID, ""))
	assertRevokeOK(t, ok)
	fail := env.revokeTo(t, mux, url.Values{"client_id": {testClientID}})
	assertTokenError(t, fail, http.StatusBadRequest, "invalid_request")

	disc := httptest.NewRecorder()
	mux.ServeHTTP(disc, httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil))
	if disc.Code != http.StatusOK {
		t.Fatalf("discovery status = %d", disc.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(disc.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["revocation_endpoint"] != testIssuer+"/revoke" {
		t.Fatalf("revocation_endpoint = %v", body["revocation_endpoint"])
	}
}

func TestREV09RefreshRotationUnchanged(t *testing.T) {
	for _, tc := range oauthDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			env := newTokenEnv(t, tc.driver, nil)
			first := exchangeOffline(t, env)
			r1 := first["refresh_token"].(string)
			rotated := env.post(t, refreshForm(r1, testClientID, ""))
			assertTokenOK(t, rotated)
			r2 := decodeTokenBody(t, rotated)["refresh_token"].(string)
			if r2 == "" || r2 == r1 {
				t.Fatal("refresh did not rotate the refresh token")
			}
			assertTokenError(t, env.post(t, refreshForm(r1, testClientID, "")), http.StatusBadRequest, "invalid_grant")
			assertTokenError(t, env.post(t, refreshForm(r2, testClientID, "")), http.StatusBadRequest, "invalid_grant")
		})
	}
}

func TestREVConcurrentRefreshAndRevoke(t *testing.T) {
	for _, tc := range oauthDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			env := newTokenEnv(t, tc.driver, nil)
			r1 := exchangeOffline(t, env)["refresh_token"].(string)

			var wg sync.WaitGroup
			refreshDone := make(chan *httptest.ResponseRecorder, 1)
			revokeDone := make(chan *httptest.ResponseRecorder, 1)
			wg.Add(2)
			go func() {
				defer wg.Done()
				refreshDone <- postForm(env.handler, tokenPath, refreshForm(r1, testClientID, ""))
			}()
			go func() {
				defer wg.Done()
				revokeDone <- postForm(env.handler, revokePath, revokeForm(r1, testClientID, ""))
			}()
			wg.Wait()
			<-refreshDone
			assertRevokeOK(t, <-revokeDone)

			listed, err := env.store.ListRefreshTokens(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(listed) == 0 {
				t.Fatal("expected stored refresh tokens")
			}
			for _, rec := range listed {
				if rec.RevokedAt.IsZero() {
					t.Fatal("concurrent refresh left an active refresh token after revocation")
				}
			}
			tokens, err := env.store.ListAccessTokens(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			for _, tok := range tokens {
				if tok.RevokedAt.IsZero() {
					t.Fatal("concurrent refresh left an active access token after revocation")
				}
			}
		})
	}
}

func TestRevokeErrorsOmitSecrets(t *testing.T) {
	env := newTokenEnv(t, store.DriverSQLite, confidentialClients())
	code := env.issueFor(t, testAPIClient, "scope="+url.QueryEscape("openid offline_access"), "nonce="+testNonce)
	issued := env.post(t, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {testRedirect},
		"client_id":     {testAPIClient},
		"client_secret": {testAPISecret},
		"code_verifier": {testVerifier},
	})
	assertTokenOK(t, issued)
	r1 := decodeTokenBody(t, issued)["refresh_token"].(string)
	rec := env.revoke(t, url.Values{
		"token":         {r1},
		"client_id":     {testAPIClient},
		"client_secret": {"wrong-secret"},
	})
	body := rec.Body.String()
	for _, leak := range []string{r1, testAPISecret, "wrong-secret"} {
		if strings.Contains(body, leak) {
			t.Fatal("error body contained a secret value")
		}
	}
}

func TestPublicClientRevokeWithClientID(t *testing.T) {
	env := newTokenEnv(t, store.DriverSQLite, nil)
	r1 := exchangeOffline(t, env)["refresh_token"].(string)
	assertRevokeOK(t, env.revoke(t, revokeForm(r1, testClientID, "")))
}

func postForm(h http.Handler, path string, form url.Values) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func userinfoStatus(t *testing.T, env *tokenEnv, access string) int {
	t.Helper()
	h := oidc.New(oidc.Options{
		Issuer:           testIssuer,
		Audience:         testAudience,
		AllowedAudiences: testAllowedResources,
		Keys:             env.store,
		Tokens:           env.store,
	})
	req := httptest.NewRequest(http.MethodGet, "/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+access)
	rec := httptest.NewRecorder()
	h.UserinfoHandler().ServeHTTP(rec, req)
	return rec.Code
}

func (e *tokenEnv) revoke(t *testing.T, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	return e.revokeTo(t, e.handler, form)
}

func (e *tokenEnv) revokeTo(t *testing.T, h http.Handler, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, revokePath, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func revokeForm(token, clientID, hint string) url.Values {
	form := url.Values{
		"token":     {token},
		"client_id": {clientID},
	}
	if hint != "" {
		form.Set("token_type_hint", hint)
	}
	return form
}

func assertRevokeOK(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control = %q", rec.Header().Get("Cache-Control"))
	}
	if rec.Body.Len() != 0 {
		t.Fatalf("body = %q, want empty", rec.Body.String())
	}
}

func assertAccessRevoked(t *testing.T, env *tokenEnv, jti string) {
	t.Helper()
	revoked, err := env.store.AccessTokenRevoked(context.Background(), jti)
	if err != nil {
		t.Fatal(err)
	}
	if !revoked {
		t.Fatalf("access token %s was not revoked", jti)
	}
}

func TestREV02PublicClientSecretRejected(t *testing.T) {
	env := newTokenEnv(t, store.DriverSQLite, nil)
	form := revokeForm("unknown-value", testClientID, "")
	form.Set("client_secret", "anything")
	assertTokenError(t, env.revoke(t, form), http.StatusUnauthorized, "invalid_client")
}

func TestRevokeAccessTokenWithoutRefreshGrant(t *testing.T) {
	for _, tc := range oauthDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			env := newTokenEnv(t, tc.driver, nil)
			code := env.issue(t, "scope="+url.QueryEscape("openid"), "nonce="+testNonce)
			issued := env.post(t, publicTokenForm(code, testVerifier))
			assertTokenOK(t, issued)
			access := decodeTokenBody(t, issued)["access_token"].(string)
			jti, _ := verifyAccessToken(t, env, access)["jti"].(string)
			if userinfoStatus(t, env, access) != http.StatusOK {
				t.Fatal("userinfo refused a live access token")
			}

			assertRevokeOK(t, env.revoke(t, revokeForm(access, testClientID, "refresh_token")))
			assertAccessRevoked(t, env, jti)
			if userinfoStatus(t, env, access) != http.StatusUnauthorized {
				t.Fatal("userinfo accepted a revoked access token")
			}
			stored, err := env.store.GetAccessToken(context.Background(), jti)
			if err != nil {
				t.Fatal(err)
			}
			if stored.RevokedAt.IsZero() {
				t.Fatal("revoked access token record has no revoked_at")
			}
		})
	}
}

func TestRevokeAccessTokenRevokesRefreshGrant(t *testing.T) {
	for _, tc := range oauthDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			env := newTokenEnv(t, tc.driver, nil)
			issued := exchangeOffline(t, env)
			access := issued["access_token"].(string)
			refresh := issued["refresh_token"].(string)
			jti, _ := verifyAccessToken(t, env, access)["jti"].(string)

			assertRevokeOK(t, env.revoke(t, revokeForm(access, testClientID, "refresh_token")))
			assertAccessRevoked(t, env, jti)
			assertTokenError(t, env.post(t, refreshForm(refresh, testClientID, "")), http.StatusBadRequest, "invalid_grant")
		})
	}
}

func TestRevokeCrossClientAccessTokenLeavesGrant(t *testing.T) {
	for _, tc := range oauthDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			env := newTokenEnv(t, tc.driver, append(publicClients(), clients.Client{
				ID:           "other-app",
				RedirectURIs: []string{testRedirect},
			}))
			issued := exchangeOffline(t, env)
			access := issued["access_token"].(string)
			refresh := issued["refresh_token"].(string)
			jti, _ := verifyAccessToken(t, env, access)["jti"].(string)

			assertRevokeOK(t, env.revoke(t, revokeForm(access, "other-app", "access_token")))
			revoked, err := env.store.AccessTokenRevoked(context.Background(), jti)
			if err != nil {
				t.Fatal(err)
			}
			if revoked {
				t.Fatal("another client revoked an access token")
			}
			if userinfoStatus(t, env, access) != http.StatusOK {
				t.Fatal("cross-client revoke disabled userinfo")
			}
			assertTokenOK(t, env.post(t, refreshForm(refresh, testClientID, "")))
		})
	}
}

func TestRevokeForgedAccessTokensDoNotRevoke(t *testing.T) {
	for _, tc := range oauthDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			env := newTokenEnv(t, tc.driver, nil)
			issued := exchangeOffline(t, env)
			access := issued["access_token"].(string)
			refresh := issued["refresh_token"].(string)
			header, claims := verifyJWT(t, env, access)
			jti, _ := claims["jti"].(string)

			for _, forged := range []string{
				unsignedNoneToken(t, header, claims),
				tamperedSignatureToken(t, access),
				wrongIssuerToken(t, env, header, claims),
				foreignKeyToken(t, header, claims),
			} {
				assertRevokeOK(t, env.revoke(t, revokeForm(forged, testClientID, "access_token")))
				revoked, err := env.store.AccessTokenRevoked(context.Background(), jti)
				if err != nil {
					t.Fatal(err)
				}
				if revoked {
					t.Fatal("forged access token revoked the grant")
				}
				if userinfoStatus(t, env, access) != http.StatusOK {
					t.Fatal("forged revoke disabled userinfo")
				}
			}

			assertTokenOK(t, env.post(t, refreshForm(refresh, testClientID, "")))
		})
	}
}

func TestRevokeGenuineAccessTokenStillRevokes(t *testing.T) {
	for _, tc := range oauthDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			env := newTokenEnv(t, tc.driver, nil)
			issued := exchangeOffline(t, env)
			access := issued["access_token"].(string)
			refresh := issued["refresh_token"].(string)
			assertRevokeOK(t, env.revoke(t, revokeForm(access, testClientID, "")))
			assertTokenError(t, env.post(t, refreshForm(refresh, testClientID, "")), http.StatusBadRequest, "invalid_grant")
		})
	}
}

func unsignedNoneToken(t *testing.T, header, claims map[string]any) string {
	t.Helper()
	forgedHeader := map[string]any{"alg": "none", "typ": "at+jwt", "kid": header["kid"]}
	return encodeJWTPart(mustJSON(t, forgedHeader)) + "." + encodeJWTPart(mustJSON(t, claims)) + ".AA"
}

func tamperedSignatureToken(t *testing.T, access string) string {
	t.Helper()
	parts := strings.Split(access, ".")
	if len(parts) != 3 {
		t.Fatal("token is not a JWT")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) == 0 {
		t.Fatal("missing signature")
	}
	sig[0] ^= 0xff
	return parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func wrongIssuerToken(t *testing.T, env *tokenEnv, header, claims map[string]any) string {
	t.Helper()
	forged := cloneMap(claims)
	forged["iss"] = "https://evil.example.com"
	return signWithServerKey(t, env, header, forged)
}

func foreignKeyToken(t *testing.T, header, claims map[string]any) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signingInput := encodeJWTPart(mustJSON(t, header)) + "." + encodeJWTPart(mustJSON(t, claims))
	sum := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func signWithServerKey(t *testing.T, env *tokenEnv, header, claims map[string]any) string {
	t.Helper()
	signingInput := encodeJWTPart(mustJSON(t, header)) + "." + encodeJWTPart(mustJSON(t, claims))
	sig, alg, err := env.handler.signer.SignKID(context.Background(), header["kid"].(string), []byte(signingInput))
	if err != nil {
		t.Fatal(err)
	}
	if alg != header["alg"] {
		t.Fatalf("alg = %s", alg)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	body, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func cloneMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for key, value := range in {
		out[key] = value
	}
	return out
}

func TestRevokeRateLimitAndMethod(t *testing.T) {
	env := newTokenEnv(t, store.DriverSQLite, nil)
	get := httptest.NewRecorder()
	env.handler.ServeHTTP(get, httptest.NewRequest(http.MethodGet, revokePath, nil))
	if get.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET status = %d", get.Code)
	}
	if get.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("GET Cache-Control = %q", get.Header().Get("Cache-Control"))
	}

	env.handler.revokeGate.Limiter = limit.NewLimiter(1, time.Minute)
	assertRevokeOK(t, env.revoke(t, revokeForm("unknown-value", testClientID, "")))
	limited := env.revoke(t, revokeForm("unknown-value", testClientID, ""))
	if limited.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d body %s", limited.Code, limited.Body.String())
	}
}
