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

	"github.com/izmno/poorter/internal/store"
)

func TestDisabledUserCodeExchangeIsInvalidGrant(t *testing.T) {
	env := newTokenEnv(t, store.DriverSQLite, nil)
	user, err := env.store.CreateOperatorUser(context.Background(), "user@example.com", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	env.handler.signIn = func(context.Context, *http.Request) (SignInResult, error) {
		return SignInResult{Subject: user.ID, AuthTime: time.Now().UTC()}, nil
	}
	code := env.issue(t, "scope=openid", "nonce="+testNonce)
	if err := env.store.DisableUser(context.Background(), user.ID, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	assertTokenError(t, env.post(t, publicTokenForm(code, testVerifier)), http.StatusBadRequest, "invalid_grant")
}

func TestUSR11DisabledUserRefreshIsInvalidGrant(t *testing.T) {
	for _, driver := range []string{store.DriverSQLite, store.DriverMySQL} {
		t.Run(driver, func(t *testing.T) {
			env := newTokenEnv(t, driver, nil)
			user, err := env.store.CreateOperatorUser(context.Background(), "user@example.com", time.Now().UTC())
			if err != nil {
				t.Fatal(err)
			}
			env.handler.signIn = func(context.Context, *http.Request) (SignInResult, error) {
				return SignInResult{Subject: user.ID, AuthTime: time.Now().UTC()}, nil
			}
			code := env.issue(t, "scope="+url.QueryEscape("openid offline_access"), "nonce="+testNonce)
			ok := env.post(t, publicTokenForm(code, testVerifier))
			assertTokenOK(t, ok)
			refresh, _ := decodeTokenBody(t, ok)["refresh_token"].(string)
			if refresh == "" {
				t.Fatal("missing refresh_token")
			}
			if err := env.store.DisableUser(context.Background(), user.ID, time.Now().UTC()); err != nil {
				t.Fatal(err)
			}
			rec := env.post(t, refreshForm(refresh, testClientID, ""))
			assertTokenError(t, rec, http.StatusBadRequest, "invalid_grant")
			body := decodeTokenBody(t, rec)
			if body["access_token"] != nil || body["refresh_token"] != nil || body["id_token"] != nil {
				t.Fatalf("disabled refresh issued tokens: %v", body)
			}
		})
	}
}

func TestDisableAndExchangeRaceLeavesNoLiveToken(t *testing.T) {
	for _, driver := range []string{store.DriverSQLite, store.DriverMySQL} {
		t.Run(driver, func(t *testing.T) {
			for round := 0; round < 30; round++ {
				env := newTokenEnv(t, driver, nil)
				user, err := env.store.CreateOperatorUser(context.Background(), "user@example.com", time.Now().UTC())
				if err != nil {
					t.Fatal(err)
				}
				env.handler.signIn = func(context.Context, *http.Request) (SignInResult, error) {
					return SignInResult{Subject: user.ID, AuthTime: time.Now().UTC()}, nil
				}
				code := env.issue(t, "scope="+url.QueryEscape("openid offline_access"), "nonce="+testNonce)
				form := publicTokenForm(code, testVerifier)
				var wg sync.WaitGroup
				wg.Add(1)
				startDisable := round%2 == 0
				if startDisable {
					go func() {
						defer wg.Done()
						time.Sleep(time.Duration(round%5) * time.Millisecond)
						if err := env.store.DisableUser(context.Background(), user.ID, time.Now().UTC()); err != nil {
							t.Errorf("disable: %v", err)
						}
					}()
					time.Sleep(time.Duration((round+1)%3) * time.Millisecond)
					exchangeCode(env, form)
				} else {
					go func() {
						defer wg.Done()
						time.Sleep(time.Duration(round%5) * time.Millisecond)
						exchangeCode(env, form)
					}()
					time.Sleep(time.Duration((round+1)%3) * time.Millisecond)
					if err := env.store.DisableUser(context.Background(), user.ID, time.Now().UTC()); err != nil {
						t.Fatal(err)
					}
				}
				wg.Wait()
				assertNoLiveUserTokens(t, env.store, user.ID)
			}
		})
	}
}

func exchangeCode(env *tokenEnv, form url.Values) {
	req := httptest.NewRequest(http.MethodPost, tokenPath, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	env.handler.ServeHTTP(rec, req)
}

func assertNoLiveUserTokens(t *testing.T, st *store.SQLStore, subject string) {
	t.Helper()
	refresh, err := st.ListRefreshTokens(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, rec := range refresh {
		if rec.Subject == subject && rec.RevokedAt.IsZero() {
			t.Fatalf("live refresh token remained for %s", subject)
		}
	}
	codes, err := st.ListAuthorizationCodes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	liveCodes := map[string]struct{}{}
	for _, rec := range codes {
		if rec.Subject == subject && rec.RevokedAt.IsZero() && rec.ExpiresAt.After(time.Now().UTC()) {
			liveCodes[rec.CodeHash] = struct{}{}
		}
	}
	if len(liveCodes) != 0 {
		t.Fatalf("live authorization code remained for %s", subject)
	}
	access, err := st.ListAccessTokens(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	codeHashes := map[string]struct{}{}
	for _, rec := range codes {
		if rec.Subject == subject {
			codeHashes[rec.CodeHash] = struct{}{}
		}
	}
	for _, rec := range access {
		if _, ok := codeHashes[rec.CodeHash]; ok && rec.RevokedAt.IsZero() {
			t.Fatalf("live access token remained for %s", subject)
		}
	}
}
