package connectors

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/izmno/poorter/internal/store"
)

func TestSES01And02SessionCookieAfterSignIn(t *testing.T) {
	for _, driver := range []string{store.DriverSQLite, store.DriverMySQL} {
		t.Run(driver, func(t *testing.T) {
			env := startEnv(t, driver)
			rec := completeSignIn(t, env, "xyz")
			if rec.Code != http.StatusFound {
				t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
			}
			raw := sessionSetCookie(t, rec)
			cookie := sessionCookieFrom(t, rec)
			if !strings.HasPrefix(cookie.Name, "__Host-") {
				t.Fatalf("cookie name = %q", cookie.Name)
			}
			decoded, err := base64.RawURLEncoding.DecodeString(cookie.Value)
			if err != nil {
				t.Fatalf("session id is not raw URL base64: %v", err)
			}
			if len(decoded) < 16 {
				t.Fatalf("session id entropy bytes = %d, want at least 16", len(decoded))
			}
			if !cookie.Secure || !cookie.HttpOnly || cookie.Path != "/" || cookie.SameSite != http.SameSiteLaxMode {
				t.Fatalf("cookie = %+v", cookie)
			}
			if cookie.Domain != "" || cookieHasDomain(raw) {
				t.Fatalf("cookie has Domain: %q", raw)
			}
			if !strings.Contains(raw, "Secure") || !strings.Contains(raw, "HttpOnly") || !strings.Contains(raw, "SameSite=Lax") || !strings.Contains(raw, "Path=/") {
				t.Fatalf("Set-Cookie = %q", raw)
			}
		})
	}
}

func TestSES03SessionStoredAsHash(t *testing.T) {
	for _, driver := range []string{store.DriverSQLite, store.DriverMySQL} {
		t.Run(driver, func(t *testing.T) {
			env := startEnv(t, driver)
			rec := completeSignIn(t, env, "xyz")
			cookie := sessionCookieFrom(t, rec)
			listed, err := env.store.ListSessions(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(listed) != 1 {
				t.Fatalf("sessions = %d, want 1", len(listed))
			}
			if listed[0].SessionHash == cookie.Value || strings.Contains(listed[0].SessionHash, cookie.Value) {
				t.Fatal("stored session contains the cookie value")
			}
			if listed[0].SessionHash != store.HashSessionID(cookie.Value) {
				t.Fatal("stored session hash does not match the cookie")
			}
		})
	}
}

func TestSES04ValidSessionSkipsUpstream(t *testing.T) {
	for _, driver := range []string{store.DriverSQLite, store.DriverMySQL} {
		t.Run(driver, func(t *testing.T) {
			env := startEnv(t, driver)
			first := completeSignIn(t, env, "xyz")
			cookie := sessionCookieFrom(t, first)
			codes, err := env.store.ListAuthorizationCodes(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(codes) != 1 {
				t.Fatalf("codes = %d", len(codes))
			}
			subject := codes[0].Subject
			rec := authorizeWithCookie(env, "again", cookie)
			if rec.Code != http.StatusFound {
				t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
			}
			loc := rec.Header().Get("Location")
			if strings.HasPrefix(loc, env.up.issuer) {
				t.Fatalf("valid session redirected upstream: %q", loc)
			}
			parsed := parseQuery(t, loc)
			if parsed.Get("code") == "" {
				t.Fatalf("missing code in %q", loc)
			}
			stored, err := env.store.ListAuthorizationCodes(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(stored) != 2 {
				t.Fatalf("codes = %d, want 2", len(stored))
			}
			if stored[1].Subject != subject && stored[0].Subject != subject {
				t.Fatal("authorization did not complete for the session user")
			}
			for _, code := range stored {
				if code.Subject != subject {
					t.Fatalf("code subject = %q, want %q", code.Subject, subject)
				}
			}
		})
	}
}

func TestOUT01LogoutMakesAuthorizeStartUpstream(t *testing.T) {
	for _, driver := range []string{store.DriverSQLite, store.DriverMySQL} {
		t.Run(driver, func(t *testing.T) {
			env := startEnv(t, driver)
			cookie := sessionCookieFrom(t, completeSignIn(t, env, "xyz"))
			confirm := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/logout", nil)
			req.AddCookie(cookie)
			env.handler.ServeHTTP(confirm, req)
			if confirm.Code != http.StatusOK {
				t.Fatalf("confirm status = %d body %s", confirm.Code, confirm.Body.String())
			}
			csrf := logoutCSRFFrom(t, confirm)
			form := url.Values{"csrf": {csrfTokenFromConfirm(t, confirm.Body.String())}}
			post := httptest.NewRequest(http.MethodPost, "/logout", strings.NewReader(form.Encode()))
			post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			post.Header.Set("Origin", testIssuer)
			post.AddCookie(cookie)
			post.AddCookie(csrf)
			done := httptest.NewRecorder()
			env.handler.ServeHTTP(done, post)
			if done.Code != http.StatusOK {
				t.Fatalf("logout status = %d body %s", done.Code, done.Body.String())
			}
			assertUpstreamRedirect(t, env, authorizeWithCookie(env, "again", cookie))
		})
	}
}

func logoutCSRFFrom(t *testing.T, rec *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == "__Host-poorter_logout" {
			return cookie
		}
	}
	t.Fatal("missing logout CSRF cookie")
	return nil
}

func csrfTokenFromConfirm(t *testing.T, body string) string {
	t.Helper()
	const marker = `name="csrf" value="`
	i := strings.Index(body, marker)
	if i < 0 {
		t.Fatalf("missing csrf field in %s", body)
	}
	rest := body[i+len(marker):]
	j := strings.Index(rest, `"`)
	if j < 0 {
		t.Fatal("unterminated csrf field")
	}
	return rest[:j]
}

func TestSES05MissingOrUnknownSessionStartsUpstream(t *testing.T) {
	for _, driver := range []string{store.DriverSQLite, store.DriverMySQL} {
		t.Run(driver, func(t *testing.T) {
			env := startEnv(t, driver)
			none := env.authorize("xyz")
			assertUpstreamRedirect(t, env, none)

			bogus := authorizeWithCookie(env, "xyz", &http.Cookie{Name: sessionCookie, Value: "bogus"})
			assertUpstreamRedirect(t, env, bogus)
		})
	}
}

func TestSES06IdleLifetimeEndsSession(t *testing.T) {
	for _, driver := range []string{store.DriverSQLite, store.DriverMySQL} {
		t.Run(driver, func(t *testing.T) {
			env := startEnv(t, driver)
			cookie := sessionCookieFrom(t, completeSignIn(t, env, "xyz"))
			env.clock.Advance(12*time.Hour + time.Minute)
			rec := authorizeWithCookie(env, "xyz", cookie)
			assertUpstreamRedirect(t, env, rec)
		})
	}
}

func TestSES06IdleLifetimeIsConfigurable(t *testing.T) {
	env := startEnv(t, store.DriverSQLite)
	env.conn.sessionIdleLifetime = time.Minute
	cookie := sessionCookieFrom(t, completeSignIn(t, env, "xyz"))
	env.clock.Advance(2 * time.Minute)
	assertUpstreamRedirect(t, env, authorizeWithCookie(env, "xyz", cookie))
}

func TestSES07AbsoluteLifetimeEndsSession(t *testing.T) {
	for _, driver := range []string{store.DriverSQLite, store.DriverMySQL} {
		t.Run(driver, func(t *testing.T) {
			env := startEnv(t, driver)
			cookie := sessionCookieFrom(t, completeSignIn(t, env, "xyz"))
			keepSessionAlive(t, env, cookie, 7*24*time.Hour-2*time.Minute)
			env.clock.Advance(time.Hour + 3*time.Minute)
			rec := authorizeWithCookie(env, "xyz", cookie)
			assertUpstreamRedirect(t, env, rec)
		})
	}
}

func TestSES07AbsoluteLifetimeIsConfigurable(t *testing.T) {
	env := startEnv(t, store.DriverSQLite)
	env.conn.sessionAbsoluteLifetime = 2 * time.Hour
	env.conn.sessionIdleLifetime = time.Hour
	cookie := sessionCookieFrom(t, completeSignIn(t, env, "xyz"))
	env.clock.Advance(45 * time.Minute)
	used := authorizeWithCookie(env, "mid", cookie)
	if parseQuery(t, used.Header().Get("Location")).Get("code") == "" {
		t.Fatalf("session died before configured absolute lifetime: %q", used.Header().Get("Location"))
	}
	env.clock.Advance(45 * time.Minute)
	used = authorizeWithCookie(env, "mid2", cookie)
	if parseQuery(t, used.Header().Get("Location")).Get("code") == "" {
		t.Fatalf("session died before configured absolute lifetime: %q", used.Header().Get("Location"))
	}
	env.clock.Advance(31 * time.Minute)
	assertUpstreamRedirect(t, env, authorizeWithCookie(env, "xyz", cookie))
}

func TestSES08DisabledUserSessionIssuesNoCode(t *testing.T) {
	for _, driver := range []string{store.DriverSQLite, store.DriverMySQL} {
		t.Run(driver, func(t *testing.T) {
			env := startEnv(t, driver)
			first := completeSignIn(t, env, "xyz")
			cookie := sessionCookieFrom(t, first)
			codes, err := env.store.ListAuthorizationCodes(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if err := env.store.DisableUser(context.Background(), codes[0].Subject, env.clock.Now()); err != nil {
				t.Fatal(err)
			}
			rec := authorizeWithCookie(env, "xyz", cookie)
			if rec.Code == http.StatusFound {
				parsed := parseQuery(t, rec.Header().Get("Location"))
				if parsed.Get("code") != "" {
					t.Fatal("disabled user session issued a code")
				}
			}
			after, err := env.store.ListAuthorizationCodes(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(after) != 1 {
				t.Fatalf("codes = %d, want 1", len(after))
			}
		})
	}
}

func TestSES09NewSessionIDOnSignIn(t *testing.T) {
	for _, driver := range []string{store.DriverSQLite, store.DriverMySQL} {
		t.Run(driver, func(t *testing.T) {
			env := startEnv(t, driver)
			first := completeSignIn(t, env, "one")
			old := sessionCookieFrom(t, first)
			upstream, bind, _ := env.startSignIn("two")
			code := env.up.issueCode(upstream.Get("code_challenge"), upstream.Get("nonce"))
			req := callbackRequest(env, "code="+url.QueryEscape(code)+"&state="+url.QueryEscape(upstream.Get("state")), bind, old)
			rec := httptest.NewRecorder()
			env.handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusFound {
				t.Fatalf("second sign-in status = %d body %s", rec.Code, rec.Body.String())
			}
			next := sessionCookieFrom(t, rec)
			if next.Value == old.Value {
				t.Fatal("sign-in reused the previous session id")
			}
			reuse := authorizeWithCookie(env, "old", old)
			assertUpstreamRedirect(t, env, reuse)
		})
	}
}

func TestSES10ExistingTokenTestsRemainThePreservedCheck(t *testing.T) {
	env := startEnv(t, store.DriverSQLite)
	rec := completeSignIn(t, env, "xyz")
	if parseQuery(t, rec.Header().Get("Location")).Get("code") == "" {
		t.Fatal("sign-in no longer issues a code")
	}
}

func TestSessionIDIsNotLogged(t *testing.T) {
	env := startEnv(t, store.DriverSQLite)
	rec := completeSignIn(t, env, "xyz")
	cookie := sessionCookieFrom(t, rec)
	haystack := env.logs.String() + rec.Body.String() + rec.Header().Get("Location")
	if strings.Contains(haystack, cookie.Value) {
		t.Fatal("session id appeared in logs, pages, or generated URLs")
	}
}

func TestConcurrentAuthorizeWithOneSession(t *testing.T) {
	for _, driver := range []string{store.DriverSQLite, store.DriverMySQL} {
		t.Run(driver, func(t *testing.T) {
			env := startEnv(t, driver)
			cookie := sessionCookieFrom(t, completeSignIn(t, env, "xyz"))
			var wg sync.WaitGroup
			results := make(chan string, 2)
			for i := 0; i < 2; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					rec := authorizeWithCookie(env, "xyz", cookie)
					results <- rec.Header().Get("Location")
				}()
			}
			wg.Wait()
			close(results)
			for loc := range results {
				if strings.HasPrefix(loc, env.up.issuer) {
					t.Fatalf("concurrent session request went upstream: %q", loc)
				}
				if parseQuery(t, loc).Get("code") == "" {
					t.Fatalf("concurrent session request issued no code: %q", loc)
				}
			}
		})
	}
}

func keepSessionAlive(t *testing.T, env *testEnv, cookie *http.Cookie, total time.Duration) {
	t.Helper()
	var elapsed time.Duration
	for elapsed < total {
		step := 11 * time.Hour
		if elapsed+step > total {
			step = total - elapsed
		}
		env.clock.Advance(step)
		elapsed += step
		rec := authorizeWithCookie(env, "keep", cookie)
		if rec.Code != http.StatusFound || parseQuery(t, rec.Header().Get("Location")).Get("code") == "" {
			t.Fatalf("session died while kept alive after %s: %d %q", elapsed, rec.Code, rec.Header().Get("Location"))
		}
	}
}

func sessionSetCookie(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	for _, raw := range rec.Header().Values("Set-Cookie") {
		if strings.HasPrefix(raw, sessionCookie+"=") {
			return raw
		}
	}
	t.Fatal("missing session Set-Cookie")
	return ""
}

func sessionCookieFrom(t *testing.T, rec *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == sessionCookie {
			return cookie
		}
	}
	t.Fatal("missing session cookie")
	return nil
}

func cookieHasDomain(raw string) bool {
	for _, part := range strings.Split(raw, ";") {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(part)), "domain=") {
			return true
		}
	}
	return false
}

func authorizeWithCookie(env *testEnv, state string, cookie *http.Cookie) *httptest.ResponseRecorder {
	env.t.Helper()
	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", testClientID)
	q.Set("redirect_uri", testRedirect)
	q.Set("code_challenge", testChallenge)
	q.Set("code_challenge_method", "S256")
	q.Set("state", state)
	req := httptest.NewRequest(http.MethodGet, "/authorize?"+q.Encode(), nil)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	env.handler.ServeHTTP(rec, req)
	return rec
}

func assertUpstreamRedirect(t *testing.T, env *testEnv, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
	}
	loc := rec.Header().Get("Location")
	if !strings.HasPrefix(loc, env.up.issuer+"/authorize?") {
		t.Fatalf("Location = %q, want upstream redirect", loc)
	}
}

func callbackRequest(env *testEnv, query string, cookies ...*http.Cookie) *http.Request {
	env.t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/callback/corp?"+query, nil)
	for _, cookie := range cookies {
		if cookie != nil {
			req.AddCookie(cookie)
		}
	}
	return req
}
