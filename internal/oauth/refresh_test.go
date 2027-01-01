package oauth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/izmno/poorter/internal/clients"
	"github.com/izmno/poorter/internal/store"
)

func TestREF01RefreshTokenWithOfflineAccess(t *testing.T) {
	for _, tc := range oauthDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			env := newTokenEnv(t, tc.driver, nil)
			code := env.issue(t, "scope="+url.QueryEscape("openid offline_access"), "nonce="+testNonce)
			rec := env.post(t, publicTokenForm(code, testVerifier))
			assertTokenOK(t, rec)
			body := decodeTokenBody(t, rec)
			refresh, _ := body["refresh_token"].(string)
			if refresh == "" {
				t.Fatal("missing refresh_token")
			}
		})
	}
}

func TestREF02NoRefreshTokenWithoutOfflineAccess(t *testing.T) {
	env := newTokenEnv(t, store.DriverSQLite, nil)
	code := env.issue(t, "scope="+url.QueryEscape("openid profile"), "nonce="+testNonce)
	rec := env.post(t, publicTokenForm(code, testVerifier))
	assertTokenOK(t, rec)
	body := decodeTokenBody(t, rec)
	if _, ok := body["refresh_token"]; ok {
		t.Fatal("refresh_token present without offline_access")
	}
}

func TestREF03RefreshReturnsNewTokensAndRotates(t *testing.T) {
	for _, tc := range oauthDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			env := newTokenEnv(t, tc.driver, nil)
			first := exchangeOffline(t, env)
			r1 := first["refresh_token"].(string)
			access1 := first["access_token"].(string)

			rec := env.post(t, refreshForm(r1, testClientID, ""))
			assertTokenOK(t, rec)
			body := decodeTokenBody(t, rec)
			access2, _ := body["access_token"].(string)
			r2, _ := body["refresh_token"].(string)
			if access2 == "" || access2 == access1 {
				t.Fatal("refresh did not issue a new access token")
			}
			if r2 == "" || r2 == r1 {
				t.Fatal("refresh did not rotate the refresh token")
			}
			assertTokenError(t, env.post(t, refreshForm(r1, testClientID, "")), http.StatusBadRequest, "invalid_grant")
		})
	}
}

func TestREF04OpaqueAndHashed(t *testing.T) {
	env := newTokenEnv(t, store.DriverSQLite, nil)
	body := exchangeOffline(t, env)
	refresh := body["refresh_token"].(string)
	if strings.Count(refresh, ".") == 2 {
		t.Fatal("refresh token looks like a JWT")
	}
	values, err := env.store.RefreshTokenColumnValues(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(values) == 0 {
		t.Fatal("no stored refresh token records")
	}
	for _, value := range values {
		if value == refresh || strings.Contains(value, refresh) {
			t.Fatal("stored refresh token record contained the token value")
		}
	}
	if HashRefreshToken(refresh) == refresh {
		t.Fatal("refresh token hash matched the plaintext token")
	}
}

func TestREF05BoundToClient(t *testing.T) {
	env := newTokenEnv(t, store.DriverSQLite, append(publicClients(), clients.Client{
		ID:           "other-app",
		RedirectURIs: []string{testRedirect},
	}))
	body := exchangeOffline(t, env)
	r1 := body["refresh_token"].(string)
	rec := env.post(t, refreshForm(r1, "other-app", ""))
	assertTokenError(t, rec, http.StatusBadRequest, "invalid_grant")
	assertTokenOK(t, env.post(t, refreshForm(r1, testClientID, "")))
}

func TestREF06ReuseRevokesGrant(t *testing.T) {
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

			assertTokenError(t, env.post(t, refreshForm(r1, testClientID, "")), http.StatusBadRequest, "invalid_grant")
			assertTokenError(t, env.post(t, refreshForm(r2, testClientID, "")), http.StatusBadRequest, "invalid_grant")

			for _, jti := range []string{jti1, jti2} {
				revoked, err := env.store.AccessTokenRevoked(context.Background(), jti)
				if err != nil {
					t.Fatal(err)
				}
				if !revoked {
					t.Fatalf("access token %s was not revoked", jti)
				}
			}
		})
	}
}

func TestREF07DeadRefreshToken(t *testing.T) {
	env := newTokenEnv(t, store.DriverSQLite, nil)
	assertTokenError(t, env.post(t, refreshForm("not-a-token", testClientID, "")), http.StatusBadRequest, "invalid_grant")
}

func TestREF08Lifetimes(t *testing.T) {
	issued := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	now := issued
	env := newTokenEnvAt(t, store.DriverSQLite, nil, func() time.Time { return now }, 0)
	body := exchangeOffline(t, env)
	r1 := body["refresh_token"].(string)

	now = issued.Add(15 * 24 * time.Hour)
	assertTokenError(t, env.post(t, refreshForm(r1, testClientID, "")), http.StatusBadRequest, "invalid_grant")

	now = issued
	env = newTokenEnvAt(t, store.DriverSQLite, nil, func() time.Time { return now }, 0)
	body = exchangeOffline(t, env)
	token := body["refresh_token"].(string)
	for day := 10; day <= 80; day += 10 {
		now = issued.Add(time.Duration(day) * 24 * time.Hour)
		rec := env.post(t, refreshForm(token, testClientID, ""))
		assertTokenOK(t, rec)
		token = decodeTokenBody(t, rec)["refresh_token"].(string)
	}
	now = issued.Add(91 * 24 * time.Hour)
	assertTokenError(t, env.post(t, refreshForm(token, testClientID, "")), http.StatusBadRequest, "invalid_grant")

	now = issued
	custom := newTokenEnvAt(t, store.DriverSQLite, nil, func() time.Time { return now }, 0)
	custom.handler.refreshIdleLifetime = 2 * time.Hour
	custom.handler.refreshAbsoluteLifetime = 5 * time.Hour
	body = exchangeOffline(t, custom)
	token = body["refresh_token"].(string)
	now = issued.Add(3 * time.Hour)
	assertTokenError(t, custom.post(t, refreshForm(token, testClientID, "")), http.StatusBadRequest, "invalid_grant")
}

func TestREF09ScopeCannotWiden(t *testing.T) {
	env := newTokenEnv(t, store.DriverSQLite, nil)
	code := env.issue(t, "scope="+url.QueryEscape("openid profile offline_access"), "nonce="+testNonce)
	first := env.post(t, publicTokenForm(code, testVerifier))
	assertTokenOK(t, first)
	r1 := decodeTokenBody(t, first)["refresh_token"].(string)

	wider := env.post(t, refreshForm(r1, testClientID, "openid profile email"))
	assertTokenError(t, wider, http.StatusBadRequest, "invalid_scope")
	assertTokenOK(t, env.post(t, refreshForm(r1, testClientID, "")))

	code = env.issue(t, "scope="+url.QueryEscape("openid profile offline_access"), "nonce="+testNonce)
	first = env.post(t, publicTokenForm(code, testVerifier))
	assertTokenOK(t, first)
	r1 = decodeTokenBody(t, first)["refresh_token"].(string)
	narrow := env.post(t, refreshForm(r1, testClientID, "openid"))
	assertTokenOK(t, narrow)
	body := decodeTokenBody(t, narrow)
	if body["scope"] != "openid" {
		t.Fatalf("scope = %v", body["scope"])
	}
	kept := env.post(t, refreshForm(body["refresh_token"].(string), testClientID, ""))
	assertTokenOK(t, kept)
	if decodeTokenBody(t, kept)["scope"] != "openid" {
		t.Fatalf("narrowed scope was not kept: %v", decodeTokenBody(t, kept)["scope"])
	}
}

func TestREF10ConcurrentRefresh(t *testing.T) {
	for _, tc := range oauthDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			env := newTokenEnv(t, tc.driver, nil)
			r1 := exchangeOffline(t, env)["refresh_token"].(string)
			form := refreshForm(r1, testClientID, "")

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

			ok := 0
			for _, rec := range results {
				switch rec.Code {
				case http.StatusOK:
					ok++
				case http.StatusBadRequest:
					if decodeTokenBody(t, rec)["error"] != "invalid_grant" {
						t.Fatalf("error = %v", decodeTokenBody(t, rec)["error"])
					}
				default:
					t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
				}
			}
			if ok > 1 {
				t.Fatalf("ok=%d, want at most 1", ok)
			}
		})
	}
}

func TestREF11MissingRefreshToken(t *testing.T) {
	env := newTokenEnv(t, store.DriverSQLite, nil)
	assertTokenError(t, env.post(t, url.Values{
		"grant_type": {"refresh_token"},
		"client_id":  {testClientID},
	}), http.StatusBadRequest, "invalid_request")
}

func TestREF12AuthorizationCodeGrantUnchanged(t *testing.T) {
	env := newTokenEnv(t, store.DriverSQLite, nil)
	code := env.issue(t, "scope=openid", "nonce="+testNonce)
	rec := env.post(t, publicTokenForm(code, testVerifier))
	assertTokenOK(t, rec)
	body := decodeTokenBody(t, rec)
	if body["access_token"] == "" || body["token_type"] != "Bearer" {
		t.Fatalf("code grant body = %v", body)
	}
	if _, ok := body["refresh_token"]; ok {
		t.Fatal("code grant without offline_access issued a refresh token")
	}
}

func TestRefreshKeepsAuthTimeOnIDToken(t *testing.T) {
	authTime := time.Date(2026, 12, 30, 11, 0, 0, 0, time.UTC)
	env := newTokenEnv(t, store.DriverSQLite, nil)
	env.authTime = authTime
	first := exchangeOffline(t, env)
	if first["id_token"] == nil || first["id_token"] == "" {
		t.Fatal("missing id_token on code exchange")
	}
	rec := env.post(t, refreshForm(first["refresh_token"].(string), testClientID, ""))
	assertTokenOK(t, rec)
	body := decodeTokenBody(t, rec)
	idToken, _ := body["id_token"].(string)
	if idToken == "" {
		t.Fatal("missing id_token on refresh")
	}
	_, claims := verifyJWT(t, env, idToken)
	if claims["auth_time"] != float64(authTime.Unix()) {
		t.Fatalf("auth_time = %v, want %d", claims["auth_time"], authTime.Unix())
	}
}

func TestRefreshConfidentialClientAuthentication(t *testing.T) {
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

	missing := env.post(t, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {r1},
		"client_id":     {testAPIClient},
	})
	assertTokenError(t, missing, http.StatusUnauthorized, "invalid_client")

	ok := env.post(t, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {r1},
		"client_id":     {testAPIClient},
		"client_secret": {testAPISecret},
	})
	assertTokenOK(t, ok)
}

func TestRefreshErrorsOmitSecrets(t *testing.T) {
	env := newTokenEnv(t, store.DriverSQLite, nil)
	refresh := exchangeOffline(t, env)["refresh_token"].(string)
	rec := env.post(t, refreshForm(refresh, "other-app", ""))
	if strings.Contains(rec.Body.String(), refresh) {
		t.Fatal("error body contained a refresh token")
	}
}

func exchangeOffline(t *testing.T, env *tokenEnv) map[string]any {
	t.Helper()
	code := env.issue(t, "scope="+url.QueryEscape("openid offline_access"), "nonce="+testNonce)
	rec := env.post(t, publicTokenForm(code, testVerifier))
	assertTokenOK(t, rec)
	return decodeTokenBody(t, rec)
}

func refreshForm(token, clientID, scope string) url.Values {
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {token},
		"client_id":     {clientID},
	}
	if scope != "" {
		form.Set("scope", scope)
	}
	return form
}
