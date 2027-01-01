package connectors

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/izmno/poorter/internal/store"
)

func TestUSR04KnownIdentitySignsIn(t *testing.T) {
	env := startEnvPolicy(t, store.DriverSQLite, "invite", false)
	user, err := env.store.ResolveSignIn(context.Background(), store.SignInRequest{
		Connector:     "corp",
		Issuer:        env.up.issuer,
		Subject:       "u-123",
		Email:         "user@example.com",
		EmailVerified: true,
		Policy:        "open",
		Now:           env.clock.Now(),
	})
	if err != nil {
		t.Fatal(err)
	}
	rec := completeSignIn(t, env, "xyz")
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
	}
	if parseQuery(t, rec.Header().Get("Location")).Get("code") == "" {
		t.Fatal("missing code")
	}
	stored, err := env.store.ListAuthorizationCodes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != 1 || stored[0].Subject != user.ID {
		t.Fatalf("stored = %+v, want subject %q", stored, user.ID)
	}
}

func TestUSR05DefaultInvitePolicy(t *testing.T) {
	env := startEnvPolicy(t, store.DriverSQLite, "", false)
	env.up.setIdentity("u-new", "new@example.com", true)
	rec := completeSignIn(t, env, "xyz")
	assertAccessDenied(t, rec, "xyz")
	assertNoUserOrCode(t, env)

	if err := env.store.CreateInvite(context.Background(), "new@example.com", env.clock.Now()); err != nil {
		t.Fatal(err)
	}
	env.up.setIdentity("u-new", "new@example.com", false)
	rec = completeSignIn(t, env, "xyz")
	assertAccessDenied(t, rec, "xyz")
	invite, err := env.store.GetInvite(context.Background(), "new@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !invite.ConsumedAt.IsZero() {
		t.Fatal("unverified email consumed the invite")
	}
	assertNoUserOrCode(t, env)
}

func TestUSR06AllowedEmails(t *testing.T) {
	env := startEnvPolicy(t, store.DriverSQLite, "allowed_emails", false)
	env.conn.allowedEmails = []string{"a@example.com"}
	env.up.setIdentity("u-a", "a@example.com", true)
	rec := completeSignIn(t, env, "xyz")
	if rec.Code != http.StatusFound || parseQuery(t, rec.Header().Get("Location")).Get("code") == "" {
		t.Fatalf("allowed email sign-in failed: %d %s", rec.Code, rec.Header().Get("Location"))
	}

	env2 := startEnvPolicy(t, store.DriverSQLite, "allowed_emails", false)
	env2.conn.allowedEmails = []string{"a@example.com"}
	env2.up.setIdentity("u-b", "b@example.com", true)
	assertAccessDenied(t, completeSignIn(t, env2, "xyz"), "xyz")
	assertNoUserOrCode(t, env2)
}

func TestUSR06AllowedEmailsAndDomains(t *testing.T) {
	env := startEnvPolicy(t, store.DriverSQLite, "allowed_domains", false)
	env.conn.allowedDomains = []string{"example.com"}

	env.up.setIdentity("u-a", "a@example.com", true)
	rec := completeSignIn(t, env, "xyz")
	if rec.Code != http.StatusFound || parseQuery(t, rec.Header().Get("Location")).Get("code") == "" {
		t.Fatalf("verified example.com sign-in failed: %d %s", rec.Code, rec.Header().Get("Location"))
	}

	env2 := startEnvPolicy(t, store.DriverSQLite, "allowed_domains", false)
	env2.conn.allowedDomains = []string{"example.com"}
	env2.up.setIdentity("u-b", "b@other.example", true)
	assertAccessDenied(t, completeSignIn(t, env2, "xyz"), "xyz")
	assertNoUserOrCode(t, env2)

	env3 := startEnvPolicy(t, store.DriverSQLite, "allowed_domains", false)
	env3.conn.allowedDomains = []string{"example.com"}
	env3.up.setIdentity("u-c", "c@evil-example.com", true)
	assertAccessDenied(t, completeSignIn(t, env3, "xyz"), "xyz")
	assertNoUserOrCode(t, env3)
}

func TestUSR07OpenPolicyCreatesUser(t *testing.T) {
	env := startEnvPolicy(t, store.DriverSQLite, "open", false)
	env.up.setIdentity("u-open", "open@example.com", false)
	rec := completeSignIn(t, env, "xyz")
	if rec.Code != http.StatusFound || parseQuery(t, rec.Header().Get("Location")).Get("code") == "" {
		t.Fatalf("open policy did not issue a code: %d %s", rec.Code, rec.Body.String())
	}
	ident, err := env.store.LookupIdentity(context.Background(), "corp", env.up.issuer, "u-open")
	if err != nil {
		t.Fatal(err)
	}
	if ident.UserID == "" {
		t.Fatal("identity was not linked")
	}
}

func TestUSR08RefusedPersonGetsAccessDenied(t *testing.T) {
	env := startEnvPolicy(t, store.DriverSQLite, "invite", false)
	env.up.setIdentity("u-denied", "denied@example.com", true)
	rec := completeSignIn(t, env, "xyz")
	assertAccessDenied(t, rec, "xyz")
	assertNoUserOrCode(t, env)
}

func TestUSR09NoLinkingByUnverifiedOrUntrustedEmail(t *testing.T) {
	env := startEnvPolicy(t, store.DriverSQLite, "invite", false)
	user, err := env.store.CreateOperatorUser(context.Background(), "user@example.com", env.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	env.up.setIdentity("u-other", "user@example.com", true)
	rec := completeSignIn(t, env, "xyz")
	if rec.Code != http.StatusFound {
		t.Fatalf("operator-created email should be allowed to sign up: %d", rec.Code)
	}
	ident, err := env.store.LookupIdentity(context.Background(), "corp", env.up.issuer, "u-other")
	if err != nil {
		t.Fatal(err)
	}
	if ident.UserID == user.ID {
		t.Fatal("identity was linked by email without trust_email")
	}

	env2 := startEnvPolicy(t, store.DriverSQLite, "invite", true)
	user2, err := env2.store.CreateOperatorUser(context.Background(), "user@example.com", env2.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	env2.up.setIdentity("u-trusted", "user@example.com", true)
	rec = completeSignIn(t, env2, "xyz")
	if rec.Code != http.StatusFound {
		t.Fatalf("trusted verified email did not complete: %d", rec.Code)
	}
	ident, err = env2.store.LookupIdentity(context.Background(), "corp", env2.up.issuer, "u-trusted")
	if err != nil {
		t.Fatal(err)
	}
	if ident.UserID != user2.ID {
		t.Fatalf("trusted email linked to %q, want %q", ident.UserID, user2.ID)
	}

	env3 := startEnvPolicy(t, store.DriverSQLite, "open", true)
	user3, err := env3.store.CreateOperatorUser(context.Background(), "user@example.com", env3.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	env3.up.setIdentity("u-unverified", "user@example.com", false)
	rec = completeSignIn(t, env3, "xyz")
	if rec.Code != http.StatusFound {
		t.Fatalf("open policy unverified sign-in failed: %d", rec.Code)
	}
	ident, err = env3.store.LookupIdentity(context.Background(), "corp", env3.up.issuer, "u-unverified")
	if err != nil {
		t.Fatal(err)
	}
	if ident.UserID == user3.ID {
		t.Fatal("unverified email was linked")
	}

	env4 := startEnvPolicy(t, store.DriverSQLite, "open", false)
	env4.up.setIdentity("u-attacker", "victim@example.com", true)
	if rec := completeSignIn(t, env4, "xyz"); rec.Code != http.StatusFound {
		t.Fatalf("attacker sign-up status = %d", rec.Code)
	}
	attacker, err := env4.store.LookupIdentity(context.Background(), "corp", env4.up.issuer, "u-attacker")
	if err != nil {
		t.Fatal(err)
	}
	env4.conn.trustEmail["corp"] = true
	env4.up.setIdentity("u-victim", "victim@example.com", true)
	if rec := completeSignIn(t, env4, "xyz"); rec.Code != http.StatusFound {
		t.Fatalf("victim sign-in status = %d", rec.Code)
	}
	victim, err := env4.store.LookupIdentity(context.Background(), "corp", env4.up.issuer, "u-victim")
	if err != nil {
		t.Fatal(err)
	}
	if victim.UserID == attacker.UserID {
		t.Fatal("trusted sign-in was linked to an account whose email was not trusted")
	}
}

func TestUSR11DisabledUserGetsNoCode(t *testing.T) {
	env := startEnvPolicy(t, store.DriverSQLite, "open", false)
	rec := completeSignIn(t, env, "xyz")
	if rec.Code != http.StatusFound {
		t.Fatalf("first sign-in status = %d", rec.Code)
	}
	stored, err := env.store.ListAuthorizationCodes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := env.store.DisableUser(context.Background(), stored[0].Subject, env.clock.Now()); err != nil {
		t.Fatal(err)
	}
	denied := completeSignIn(t, env, "xyz")
	assertAccessDenied(t, denied, "xyz")
	codes, err := env.store.ListAuthorizationCodes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(codes) != 1 {
		t.Fatalf("disabled user issued another code: %d", len(codes))
	}
}

func TestUSR14InviteConsumedOnFirstUse(t *testing.T) {
	env := startEnvPolicy(t, store.DriverSQLite, "invite", false)
	if err := env.store.CreateInvite(context.Background(), "new@example.com", env.clock.Now()); err != nil {
		t.Fatal(err)
	}
	env.up.setIdentity("u-1", "new@example.com", true)
	first := completeSignIn(t, env, "xyz")
	if first.Code != http.StatusFound || parseQuery(t, first.Header().Get("Location")).Get("code") == "" {
		t.Fatalf("first invited sign-in failed: %d", first.Code)
	}
	env.up.setIdentity("u-2", "new@example.com", true)
	second := completeSignIn(t, env, "xyz")
	assertAccessDenied(t, second, "xyz")
	users, err := env.store.ListUsers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 1 {
		t.Fatalf("users = %d, want 1", len(users))
	}

	env2 := startEnvPolicy(t, store.DriverSQLite, "invite", false)
	if err := env2.store.CreateInvite(context.Background(), "new@example.com", env2.clock.Now()); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	results := make(chan store.User, 2)
	errs := make(chan error, 2)
	for _, subject := range []string{"u-a", "u-b"} {
		wg.Add(1)
		go func(subject string) {
			defer wg.Done()
			user, err := env2.store.ResolveSignIn(context.Background(), store.SignInRequest{
				Connector:     "corp",
				Issuer:        env2.up.issuer,
				Subject:       subject,
				Email:         "new@example.com",
				EmailVerified: true,
				Policy:        "invite",
				Now:           time.Now().UTC(),
			})
			if err != nil {
				errs <- err
				return
			}
			results <- user
		}(subject)
	}
	wg.Wait()
	close(results)
	close(errs)
	created := 0
	for range results {
		created++
	}
	if created > 1 {
		t.Fatalf("created %d users from one invite", created)
	}
	users, err = env2.store.ListUsers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(users) > 1 {
		t.Fatalf("users = %d, want at most 1", len(users))
	}
}

func startEnvPolicy(t *testing.T, driver, policy string, trustEmail bool) *testEnv {
	t.Helper()
	env := startEnv(t, driver)
	env.conn.signupPolicy = policy
	env.conn.trustEmail["corp"] = trustEmail
	return env
}

func completeSignIn(t *testing.T, env *testEnv, state string) *httptest.ResponseRecorder {
	t.Helper()
	upstream, cookie, _ := env.startSignIn(state)
	code := env.up.issueCode(upstream.Get("code_challenge"), upstream.Get("nonce"))
	return env.callback("corp", "code="+url.QueryEscape(code)+"&state="+url.QueryEscape(upstream.Get("state")), cookie)
}

func assertAccessDenied(t *testing.T, rec *httptest.ResponseRecorder, state string) {
	t.Helper()
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302 body %s", rec.Code, rec.Body.String())
	}
	loc := rec.Header().Get("Location")
	parsed := parseQuery(t, loc)
	if parsed.Get("error") != "access_denied" {
		t.Fatalf("error = %q, want access_denied in %q", parsed.Get("error"), loc)
	}
	if parsed.Get("state") != state {
		t.Fatalf("state = %q, want %q", parsed.Get("state"), state)
	}
	if parsed.Get("code") != "" {
		t.Fatal("denied sign-up issued a code")
	}
}

func assertNoUserOrCode(t *testing.T, env *testEnv) {
	t.Helper()
	users, err := env.store.ListUsers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 0 {
		t.Fatalf("users = %d, want 0", len(users))
	}
	codes, err := env.store.ListAuthorizationCodes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(codes) != 0 {
		t.Fatalf("codes = %d, want 0", len(codes))
	}
}
