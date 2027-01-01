package oauth

import (
	"context"
	"net/http"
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
