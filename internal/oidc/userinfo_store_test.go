package oidc

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/izmno/poorter/internal/store"
)

func TestUserinfoClaimsComeFromUserStore(t *testing.T) {
	for _, driver := range []string{store.DriverSQLite, store.DriverMySQL} {
		t.Run(driver, func(t *testing.T) {
			dsn := filepath.Join(t.TempDir(), "userinfo.db")
			if driver == store.DriverMySQL {
				dsn = newOIDCMySQLDatabase(t)
			}
			env := newUserinfoEnvAt(t, driver, dsn, "rs256")
			user, err := env.store.CreateOperatorUser(context.Background(), "stored@example.com", time.Now().UTC())
			if err != nil {
				t.Fatal(err)
			}
			env.handler.users = storeProfiles{db: env.store}
			token := env.issue(t, tokenSpec{Scope: "openid profile email", Sub: user.ID})
			rec := env.get(t, token)
			assertUserinfoOK(t, rec)
			body := decodeUserinfo(t, rec)
			if body["sub"] != user.ID {
				t.Fatalf("sub = %v", body["sub"])
			}
			if body["name"] != user.DisplayName {
				t.Fatalf("name = %v, want %q", body["name"], user.DisplayName)
			}
			if body["email"] != "stored@example.com" {
				t.Fatalf("email = %v", body["email"])
			}
			if body["email_verified"] != false {
				t.Fatalf("email_verified = %v", body["email_verified"])
			}
		})
	}
}

func TestUserinfoRefusesAccessTokenAfterDisable(t *testing.T) {
	for _, driver := range []string{store.DriverSQLite, store.DriverMySQL} {
		t.Run(driver, func(t *testing.T) {
			dsn := filepath.Join(t.TempDir(), "userinfo.db")
			if driver == store.DriverMySQL {
				dsn = newOIDCMySQLDatabase(t)
			}
			env := newUserinfoEnvAt(t, driver, dsn, "rs256")
			user, err := env.store.CreateOperatorUser(context.Background(), "stored@example.com", time.Now().UTC())
			if err != nil {
				t.Fatal(err)
			}
			token := env.issue(t, tokenSpec{Scope: "openid", Sub: user.ID})
			if err := env.store.InsertAuthorizationCode(context.Background(), store.AuthorizationCode{
				CodeHash:      env.lastCodeHash,
				ClientID:      "web-app",
				RedirectURI:   "https://app.example.com/callback",
				CodeChallenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
				Resource:      "[]",
				Scope:         "openid",
				Subject:       user.ID,
				IssuedAt:      env.now,
				ExpiresAt:     env.now.Add(time.Minute),
			}); err != nil {
				t.Fatal(err)
			}
			assertUserinfoOK(t, env.get(t, token))
			if err := env.store.DisableUser(context.Background(), user.ID, env.now); err != nil {
				t.Fatal(err)
			}
			assertInvalidToken(t, env.get(t, token), token)
		})
	}
}

type storeProfiles struct {
	db *store.SQLStore
}

func (s storeProfiles) LookupUser(ctx context.Context, sub string) (UserProfile, error) {
	claims, err := s.db.LookupUserClaims(ctx, sub)
	if err != nil {
		return UserProfile{}, err
	}
	return UserProfile{
		Name:          claims.Name,
		Email:         claims.Email,
		EmailVerified: claims.EmailVerified,
	}, nil
}
