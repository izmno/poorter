package oauth

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/izmno/poorter/internal/limit"
	"github.com/izmno/poorter/internal/store"
)

func TestLIM01TokenBodyLimit(t *testing.T) {
	env := newTokenEnv(t, store.DriverSQLite, nil)
	over := postRaw(t, env.handler, tokenPath, "192.0.2.1:1234", sizedForm(limit.DefaultBody+1), nil)
	if over.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("over-limit status = %d body %s", over.Code, over.Body.String())
	}
	exact := postRaw(t, env.handler, tokenPath, "192.0.2.1:1234", sizedForm(limit.DefaultBody), nil)
	if exact.Code == http.StatusRequestEntityTooLarge {
		t.Fatal("exact body limit was treated as over the limit")
	}
}

func TestLIM01AuthorizeRevokeBodyLimits(t *testing.T) {
	env := newTokenEnv(t, store.DriverSQLite, nil)
	auth := getRaw(t, env.handler, authorizePath+"?"+validQuery(), "192.0.2.1:1234", strings.Repeat("a", limit.DefaultBody+1), nil)
	if auth.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("authorize status = %d", auth.Code)
	}
	rev := postRaw(t, env.handler, revokePath, "192.0.2.1:1234", sizedForm(limit.DefaultBody+1), nil)
	if rev.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("revoke status = %d", rev.Code)
	}
}

func TestLIM02TokenRateLimitRetryAfter(t *testing.T) {
	env := newTokenEnv(t, store.DriverSQLite, nil)
	form := url.Values{"grant_type": {"password"}}
	var last *httptest.ResponseRecorder
	for i := 0; i < limit.DefaultTokenRate+1; i++ {
		last = env.post(t, form)
	}
	if last.Code != http.StatusTooManyRequests {
		t.Fatalf("31st status = %d body %s", last.Code, last.Body.String())
	}
	if last.Header().Get("Retry-After") == "" {
		t.Fatal("missing Retry-After")
	}
}

func TestLIM03DefaultLimits(t *testing.T) {
	env := newTokenEnv(t, store.DriverSQLite, nil)
	form := url.Values{"grant_type": {"password"}}
	for i := 0; i < limit.DefaultTokenRate; i++ {
		rec := env.post(t, form)
		if rec.Code == http.StatusTooManyRequests {
			t.Fatalf("request %d was limited under the default", i+1)
		}
	}
	limited := env.post(t, form)
	if limited.Code != http.StatusTooManyRequests {
		t.Fatalf("request %d status = %d", limit.DefaultTokenRate+1, limited.Code)
	}

	h, _ := testHandler(t, store.DriverSQLite, true)
	h = New(Options{
		Issuer:           testIssuer,
		Audience:         "https://api.example.com",
		AllowedResources: testAllowedResources,
		Clients:          h.clients,
		Codes:            h.codes,
		SignIn:           h.signIn,
	})
	for i := 0; i < limit.DefaultAuthorizeRate; i++ {
		rec := getAuthorize(t, h, validQuery())
		if rec.Code == http.StatusTooManyRequests {
			t.Fatalf("authorize request %d was limited under the default", i+1)
		}
	}
	over := getAuthorize(t, h, validQuery())
	if over.Code != http.StatusTooManyRequests {
		t.Fatalf("authorize request %d status = %d", limit.DefaultAuthorizeRate+1, over.Code)
	}
}

func TestLIM04ConfiguredTokenRateLimit(t *testing.T) {
	env := newTokenEnv(t, store.DriverSQLite, nil)
	env.handler = New(Options{
		Issuer:         testIssuer,
		Audience:       testAudience,
		Clients:        env.handler.clients,
		Codes:          env.store,
		Tokens:         env.store,
		Users:          env.store,
		IssueGuard:     env.store,
		Refresh:        env.store,
		Keys:           env.store,
		Signer:         env.handler.signer,
		TokenRateLimit: 5,
		SignIn:         env.handler.signIn,
	})
	form := url.Values{"grant_type": {"password"}}
	for i := 0; i < 5; i++ {
		rec := env.post(t, form)
		if rec.Code == http.StatusTooManyRequests {
			t.Fatalf("request %d was limited", i+1)
		}
	}
	sixth := env.post(t, form)
	if sixth.Code != http.StatusTooManyRequests {
		t.Fatalf("sixth status = %d", sixth.Code)
	}
}

func TestLIM04ConfiguredTokenBodyLimit(t *testing.T) {
	env := newTokenEnv(t, store.DriverSQLite, nil)
	env.handler = New(Options{
		Issuer:         testIssuer,
		Clients:        env.handler.clients,
		TokenBodyLimit: 8,
	})
	rec := postRaw(t, env.handler, tokenPath, "192.0.2.1:1234", "123456789", nil)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d", rec.Code)
	}
}

func TestLIM05LimitsArePerClientAddress(t *testing.T) {
	env := newTokenEnv(t, store.DriverSQLite, nil)
	env.handler.tokenGate.Limiter = limit.NewLimiter(1, time.Minute)
	form := url.Values{"grant_type": {"password"}}
	first := postFormAddr(t, env.handler, tokenPath, form, "192.0.2.1:1234", nil)
	if first.Code == http.StatusTooManyRequests {
		t.Fatal("first address request was limited")
	}
	second := postFormAddr(t, env.handler, tokenPath, form, "192.0.2.1:1234", nil)
	if second.Code != http.StatusTooManyRequests {
		t.Fatalf("address A status = %d", second.Code)
	}
	other := postFormAddr(t, env.handler, tokenPath, form, "198.51.100.7:1234", nil)
	if other.Code == http.StatusTooManyRequests {
		t.Fatal("address B was limited because of address A")
	}
}

func TestLIM05ExpiredCountersAreRemoved(t *testing.T) {
	clock := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	env := newTokenEnvAt(t, store.DriverSQLite, nil, func() time.Time { return clock }, 0)
	env.handler.tokenGate.Limiter = limit.NewLimiter(1, time.Minute)
	env.handler.tokenGate.Now = func() time.Time { return clock }
	form := url.Values{"grant_type": {"password"}}
	_ = env.post(t, form)
	limited := env.post(t, form)
	if limited.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d", limited.Code)
	}
	clock = clock.Add(time.Minute + time.Second)
	later := env.post(t, form)
	if later.Code == http.StatusTooManyRequests {
		t.Fatal("request after the window was still limited")
	}
	if env.handler.tokenGate.Limiter.Tracked() != 1 {
		t.Fatalf("tracked = %d, want 1", env.handler.tokenGate.Limiter.Tracked())
	}
}

func TestLIM06ForwardedAddressIgnoredWithoutTrustedProxy(t *testing.T) {
	env := newTokenEnv(t, store.DriverSQLite, nil)
	env.handler.tokenGate.Limiter = limit.NewLimiter(1, time.Minute)
	form := url.Values{"grant_type": {"password"}}
	_ = postFormAddr(t, env.handler, tokenPath, form, "192.0.2.1:1234", nil)
	spoof := postFormAddr(t, env.handler, tokenPath, form, "192.0.2.1:1234", http.Header{"X-Forwarded-For": []string{"203.0.113.9"}})
	if spoof.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", spoof.Code)
	}
}

func TestLIM07TrustedProxyUsesForwardedAddress(t *testing.T) {
	env := newTokenEnv(t, store.DriverSQLite, nil)
	env.handler = New(Options{
		Issuer:         testIssuer,
		Clients:        env.handler.clients,
		TokenRateLimit: 1,
		TrustedProxies: []string{"127.0.0.1"},
	})
	form := url.Values{"grant_type": {"password"}}
	headers := http.Header{"X-Forwarded-For": []string{"203.0.113.9, 198.51.100.7"}}
	first := postFormAddr(t, env.handler, tokenPath, form, "127.0.0.1:9999", headers)
	if first.Code == http.StatusTooManyRequests {
		t.Fatal("first forwarded request was limited")
	}
	second := postFormAddr(t, env.handler, tokenPath, form, "127.0.0.1:9999", headers)
	if second.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", second.Code)
	}
	other := postFormAddr(t, env.handler, tokenPath, form, "127.0.0.1:9999", http.Header{"X-Forwarded-For": []string{"203.0.113.10"}})
	if other.Code == http.StatusTooManyRequests {
		t.Fatal("a different forwarded address was limited")
	}
}

func TestLIM08LimitResponsesContainNoRequestData(t *testing.T) {
	env := newTokenEnv(t, store.DriverSQLite, nil)
	env.handler.tokenGate.Limiter = limit.NewLimiter(1, time.Minute)
	form := url.Values{"grant_type": {"password"}, "code": {"SECRETCODE123"}}
	_ = env.post(t, form)
	limited := env.post(t, form)
	if limited.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d", limited.Code)
	}
	if strings.Contains(limited.Body.String(), "SECRETCODE123") {
		t.Fatal("429 body contained request data")
	}
	over := postRaw(t, env.handler, tokenPath, "198.51.100.8:1234", "code=SECRETCODE123&"+strings.Repeat("a", limit.DefaultBody), nil)
	if over.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("413 status = %d", over.Code)
	}
	if strings.Contains(over.Body.String(), "SECRETCODE123") {
		t.Fatal("413 body contained request data")
	}
}

func TestLIM03RevokeDefaultRateLimit(t *testing.T) {
	env := newTokenEnv(t, store.DriverSQLite, nil)
	form := revokeForm("unknown-value", testClientID, "")
	for i := 0; i < limit.DefaultRevokeRate; i++ {
		rec := env.revoke(t, form)
		if rec.Code == http.StatusTooManyRequests {
			t.Fatalf("revoke request %d was limited under the default", i+1)
		}
	}
	over := env.revoke(t, form)
	if over.Code != http.StatusTooManyRequests {
		t.Fatalf("revoke request %d status = %d", limit.DefaultRevokeRate+1, over.Code)
	}
	if over.Header().Get("Retry-After") == "" {
		t.Fatal("missing Retry-After")
	}
}

func TestLIM10SuccessfulTokenExchangeUnchanged(t *testing.T) {
	env := newTokenEnv(t, store.DriverSQLite, nil)
	code := env.issue(t, "scope=openid", "nonce="+testNonce)
	assertTokenOK(t, env.post(t, publicTokenForm(code, testVerifier)))
}

func sizedForm(n int) string {
	prefix := "grant_type=password&pad="
	if n < len(prefix) {
		return strings.Repeat("a", n)
	}
	return prefix + strings.Repeat("a", n-len(prefix))
}

func postRaw(t *testing.T, h http.Handler, path, addr, body string, headers http.Header) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = addr
	for key, values := range headers {
		for _, value := range values {
			req.Header.Add(key, value)
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func postFormAddr(t *testing.T, h http.Handler, path string, form url.Values, addr string, headers http.Header) *httptest.ResponseRecorder {
	t.Helper()
	return postRaw(t, h, path, addr, form.Encode(), headers)
}

func getRaw(t *testing.T, h http.Handler, path, addr, body string, headers http.Header) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, strings.NewReader(body))
	req.RemoteAddr = addr
	for key, values := range headers {
		for _, value := range values {
			req.Header.Add(key, value)
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}
