package store

import (
	"context"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func TestUSR01UserRecord(t *testing.T) {
	for _, tc := range suiteTargets(t) {
		t.Run(tc.driver, func(t *testing.T) {
			st := migratedUserStore(t, tc.driver, tc.dsn)
			now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
			user, err := st.CreateOperatorUser(context.Background(), "user@example.com", now)
			if err != nil {
				t.Fatal(err)
			}
			got, err := st.GetUser(context.Background(), user.ID)
			if err != nil {
				t.Fatal(err)
			}
			if !uuidPattern.MatchString(got.ID) {
				t.Fatalf("id = %q, want UUID", got.ID)
			}
			if got.State != UserActive {
				t.Fatalf("state = %q", got.State)
			}
			if got.Email != "user@example.com" {
				t.Fatalf("email = %q", got.Email)
			}
			if got.CreatedAt.IsZero() || got.UpdatedAt.IsZero() {
				t.Fatal("missing timestamps")
			}
		})
	}
}

func TestUSR02UserIDsNeverReused(t *testing.T) {
	for _, tc := range suiteTargets(t) {
		t.Run(tc.driver, func(t *testing.T) {
			st := migratedUserStore(t, tc.driver, tc.dsn)
			now := time.Now().UTC()
			first, err := st.CreateOperatorUser(context.Background(), "user@example.com", now)
			if err != nil {
				t.Fatal(err)
			}
			if err := st.DisableUser(context.Background(), first.ID, now); err != nil {
				t.Fatal(err)
			}
			second, err := st.CreateOperatorUser(context.Background(), "user@example.com", now)
			if err != nil {
				t.Fatal(err)
			}
			if second.ID == first.ID {
				t.Fatal("disabled user id was reused")
			}
		})
	}
}

func TestUSR03IdentityBelongsToOneUser(t *testing.T) {
	for _, tc := range suiteTargets(t) {
		t.Run(tc.driver, func(t *testing.T) {
			st := migratedUserStore(t, tc.driver, tc.dsn)
			now := time.Now().UTC()
			userA, err := st.CreateOperatorUser(context.Background(), "a@example.com", now)
			if err != nil {
				t.Fatal(err)
			}
			userB, err := st.CreateOperatorUser(context.Background(), "b@example.com", now)
			if err != nil {
				t.Fatal(err)
			}
			ident := Identity{Connector: "corp", Issuer: "https://idp.example.com", Subject: "u-123", UserID: userA.ID, Type: "oidc", CreatedAt: now}
			if err := st.LinkIdentity(context.Background(), ident); err != nil {
				t.Fatal(err)
			}
			got, err := st.LookupIdentity(context.Background(), "corp", "https://idp.example.com", "u-123")
			if err != nil {
				t.Fatal(err)
			}
			if got.UserID != userA.ID {
				t.Fatalf("user = %q, want %q", got.UserID, userA.ID)
			}
			ident.UserID = userB.ID
			if err := st.LinkIdentity(context.Background(), ident); err != ErrIdentityLinked {
				t.Fatalf("relink error = %v, want identity already linked", err)
			}
		})
	}
}

func TestUSR12UsersBehaveTheSameOnBothDatabases(t *testing.T) {
	TestUSR01UserRecord(t)
	TestUSR03IdentityBelongsToOneUser(t)
}

func TestEmailLookupIsExactOnBothDatabases(t *testing.T) {
	for _, tc := range suiteTargets(t) {
		t.Run(tc.driver, func(t *testing.T) {
			st := migratedUserStore(t, tc.driver, tc.dsn)
			now := time.Now().UTC()
			if _, err := st.CreateOperatorUser(context.Background(), "victim@example.com", now); err != nil {
				t.Fatal(err)
			}
			got, err := st.FindUsersByEmail(context.Background(), "vïctim@example.com")
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != 0 {
				t.Fatalf("accent-folded email matched: %+v", got)
			}
		})
	}
}

func TestDisableUserRevokesRefreshAndAccessTokens(t *testing.T) {
	for _, tc := range suiteTargets(t) {
		t.Run(tc.driver, func(t *testing.T) {
			st := migratedUserStore(t, tc.driver, tc.dsn)
			now := time.Now().UTC()
			user, err := st.CreateOperatorUser(context.Background(), "user@example.com", now)
			if err != nil {
				t.Fatal(err)
			}
			codeHash := "grant-" + user.ID
			if err := st.InsertAuthorizationCode(context.Background(), AuthorizationCode{
				CodeHash:      codeHash,
				ClientID:      "web-app",
				RedirectURI:   "https://app.example.com/callback",
				CodeChallenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
				Resource:      "[]",
				Scope:         "openid offline_access",
				Subject:       user.ID,
				IssuedAt:      now,
				ExpiresAt:     now.Add(time.Minute),
			}); err != nil {
				t.Fatal(err)
			}
			if err := st.InsertRefreshToken(context.Background(), RefreshToken{
				TokenHash:      "refresh-" + user.ID,
				GrantID:        codeHash,
				ClientID:       "web-app",
				Subject:        user.ID,
				Scope:          "openid offline_access",
				GrantCreatedAt: now,
				IssuedAt:       now,
			}); err != nil {
				t.Fatal(err)
			}
			if err := st.InsertAccessToken(context.Background(), AccessToken{
				JTI:       "jti-" + user.ID,
				CodeHash:  codeHash,
				ExpiresAt: now.Add(10 * time.Minute),
			}); err != nil {
				t.Fatal(err)
			}
			if err := st.DisableUser(context.Background(), user.ID, now); err != nil {
				t.Fatal(err)
			}
			refresh, err := st.GetRefreshToken(context.Background(), "refresh-"+user.ID)
			if err != nil {
				t.Fatal(err)
			}
			if refresh.RevokedAt.IsZero() {
				t.Fatal("refresh token was not revoked")
			}
			revoked, err := st.AccessTokenRevoked(context.Background(), "jti-"+user.ID)
			if err != nil {
				t.Fatal(err)
			}
			if !revoked {
				t.Fatal("access token was not revoked")
			}
			got, err := st.GetUser(context.Background(), user.ID)
			if err != nil {
				t.Fatal(err)
			}
			if got.State != UserDisabled {
				t.Fatalf("state = %q", got.State)
			}
		})
	}
}

func TestCreateRejectsLongEmail(t *testing.T) {
	for _, tc := range suiteTargets(t) {
		t.Run(tc.driver, func(t *testing.T) {
			st := migratedUserStore(t, tc.driver, tc.dsn)
			longEmail := strings.Repeat("a", 250) + "@example.com"
			if _, err := st.CreateOperatorUser(context.Background(), longEmail, time.Now().UTC()); err == nil {
				t.Fatal("long email was accepted")
			}
		})
	}
}

func TestSignInRejectsLongSubject(t *testing.T) {
	for _, tc := range suiteTargets(t) {
		t.Run(tc.driver, func(t *testing.T) {
			st := migratedUserStore(t, tc.driver, tc.dsn)
			_, err := st.ResolveSignIn(context.Background(), SignInRequest{
				Connector:     "corp",
				Issuer:        "https://idp.example.com",
				Subject:       strings.Repeat("s", 256),
				Email:         "user@example.com",
				EmailVerified: true,
				Policy:        PolicyOpen,
				Now:           time.Now().UTC(),
			})
			if err == nil {
				t.Fatal("long subject was accepted")
			}
		})
	}
}

func TestSignInRejectsLongIssuer(t *testing.T) {
	for _, tc := range suiteTargets(t) {
		t.Run(tc.driver, func(t *testing.T) {
			st := migratedUserStore(t, tc.driver, tc.dsn)
			_, err := st.ResolveSignIn(context.Background(), SignInRequest{
				Connector:     "corp",
				Issuer:        "https://" + strings.Repeat("i", 510),
				Subject:       "u-1",
				Email:         "user@example.com",
				EmailVerified: true,
				Policy:        PolicyOpen,
				Now:           time.Now().UTC(),
			})
			if err == nil {
				t.Fatal("long issuer was accepted")
			}
		})
	}
}

func TestSignInRejectsLongDisplayName(t *testing.T) {
	for _, tc := range suiteTargets(t) {
		t.Run(tc.driver, func(t *testing.T) {
			st := migratedUserStore(t, tc.driver, tc.dsn)
			_, err := st.ResolveSignIn(context.Background(), SignInRequest{
				Connector:     "corp",
				Issuer:        "https://idp.example.com",
				Subject:       "u-1",
				Email:         "user@example.com",
				EmailVerified: true,
				DisplayName:   strings.Repeat("n", 256),
				Policy:        PolicyOpen,
				Now:           time.Now().UTC(),
			})
			if err == nil {
				t.Fatal("long display name was accepted")
			}
		})
	}
}

func TestInviteRejectsLongEmail(t *testing.T) {
	st := migratedUserStore(t, DriverSQLite, filepath.Join(t.TempDir(), "invite-len.db"))
	longEmail := strings.Repeat("a", 310) + "@example.com"
	if err := st.CreateInvite(context.Background(), longEmail, time.Now().UTC()); err == nil {
		t.Fatal("long invite email was accepted")
	}
}

func TestSignInRetriesMySQLDeadlock(t *testing.T) {
	st := migratedUserStore(t, DriverMySQL, newMySQLDatabase(t))
	var calls int
	signInRetryProbe = func(attempt int) error {
		calls++
		if attempt == 0 {
			return fmt.Errorf("Error 1213: Deadlock found when trying to get lock")
		}
		if attempt == 1 {
			return fmt.Errorf("Error 1205: Lock wait timeout exceeded")
		}
		return nil
	}
	t.Cleanup(func() { signInRetryProbe = nil })
	user, err := st.ResolveSignIn(context.Background(), SignInRequest{
		Connector:     "corp",
		Issuer:        "https://idp.example.com",
		Subject:       "u-retry",
		Email:         "retry@example.com",
		EmailVerified: true,
		Policy:        PolicyOpen,
		Now:           time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if user.ID == "" || calls < 3 {
		t.Fatalf("retry did not run: calls=%d user=%q", calls, user.ID)
	}
}

func TestInviteSameEmailKeepsOneInvite(t *testing.T) {
	st := migratedUserStore(t, DriverSQLite, filepath.Join(t.TempDir(), "invite.db"))
	now := time.Now().UTC()
	if err := st.CreateInvite(context.Background(), "user@example.com", now); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateInvite(context.Background(), "User@Example.com", now); err != nil {
		t.Fatal(err)
	}
	invite, err := st.GetInvite(context.Background(), "user@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !invite.ConsumedAt.IsZero() {
		t.Fatal("invite was consumed")
	}
}

func TestConcurrentUnknownIdentityCreatesAtMostOneUser(t *testing.T) {
	for _, tc := range suiteTargets(t) {
		t.Run(tc.driver, func(t *testing.T) {
			st := migratedUserStore(t, tc.driver, tc.dsn)
			req := SignInRequest{
				Connector:     "corp",
				Issuer:        "https://idp.example.com",
				Subject:       "u-123",
				Email:         "new@example.com",
				EmailVerified: true,
				Policy:        PolicyOpen,
				Now:           time.Now().UTC(),
			}
			var wg sync.WaitGroup
			ids := make(chan string, 2)
			errs := make(chan error, 2)
			for i := 0; i < 2; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					user, err := st.ResolveSignIn(context.Background(), req)
					if err != nil {
						errs <- err
						return
					}
					ids <- user.ID
				}()
			}
			wg.Wait()
			close(ids)
			close(errs)
			for err := range errs {
				t.Fatal(err)
			}
			seen := map[string]struct{}{}
			for id := range ids {
				seen[id] = struct{}{}
			}
			if len(seen) != 1 {
				t.Fatalf("user ids = %v, want one", seen)
			}
			users, err := st.ListUsers(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(users) != 1 {
				t.Fatalf("users = %d, want 1", len(users))
			}
		})
	}
}

func migratedUserStore(t *testing.T, driver, dsn string) *SQLStore {
	t.Helper()
	st, err := Open(context.Background(), driver, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	return st
}
