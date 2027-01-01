package oauth

import (
	"context"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/izmno/poorter/internal/store"
)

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
			code := env.issue(t, "scope=openid", "nonce="+testNonce)
			ok := env.post(t, publicTokenForm(code, testVerifier))
			assertTokenOK(t, ok)
			refresh, _ := decodeTokenBody(t, ok)["refresh_token"].(string)
			if refresh == "" {
				t.Fatal("missing refresh_token")
			}
			if err := env.store.DisableUser(context.Background(), user.ID, time.Now().UTC()); err != nil {
				t.Fatal(err)
			}
			rec := env.post(t, url.Values{
				"grant_type":    {"refresh_token"},
				"refresh_token": {refresh},
				"client_id":     {testClientID},
			})
			assertTokenError(t, rec, http.StatusBadRequest, "invalid_grant")
		})
	}
}

func TestUSR11DisabledUserCodeExchangeIsInvalidGrant(t *testing.T) {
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
