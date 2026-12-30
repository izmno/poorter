package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/izmno/poorter/internal/keys"
	"github.com/izmno/poorter/internal/oidc"
	"github.com/izmno/poorter/internal/store"
)

func TestHealthzReturnsOK(t *testing.T) {
	h, cleanup := readyOpsHandler(t)
	defer cleanup()

	rec := opsGET(t, h, healthPath)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if strings.TrimSpace(rec.Body.String()) != healthBody {
		t.Fatalf("body = %q, want %q", rec.Body.String(), healthBody)
	}
	assertOpsBodyHasNoInternals(t, rec.Body.String())
}

func TestReadyzReturnsOKWhenDatabaseAndKeyAreAvailable(t *testing.T) {
	h, cleanup := readyOpsHandler(t)
	defer cleanup()

	rec := opsGET(t, h, readyPath)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if strings.TrimSpace(rec.Body.String()) != readyBody {
		t.Fatalf("body = %q, want %q", rec.Body.String(), readyBody)
	}
	assertOpsBodyHasNoInternals(t, rec.Body.String())
}

func TestReadyzReturnsUnavailableWhenDatabaseIsStopped(t *testing.T) {
	st, h := readyStoreHandler(t)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	health := opsGET(t, h, healthPath)
	if health.Code != http.StatusOK {
		t.Fatalf("health status = %d, want 200", health.Code)
	}

	rec := opsGET(t, h, readyPath)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
	if strings.TrimSpace(rec.Body.String()) != notReadyBody {
		t.Fatalf("body = %q, want %q", rec.Body.String(), notReadyBody)
	}
	assertOpsBodyHasNoInternals(t, rec.Body.String())
}

func TestReadyzReturnsUnavailableWhenSigningKeyIsMissing(t *testing.T) {
	dsn := filepath.Join(t.TempDir(), "nokey.db")
	st, err := store.Open(t.Context(), "sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if _, err := st.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	h := newServeHandler(oidc.New(oidc.Options{Issuer: "https://auth.example.com", Keys: st}), st, testMasterKeyHex, newMetrics())

	rec := opsGET(t, h, readyPath)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
	if strings.TrimSpace(rec.Body.String()) != notReadyBody {
		t.Fatalf("body = %q, want %q", rec.Body.String(), notReadyBody)
	}
	assertOpsBodyHasNoInternals(t, rec.Body.String())
}

func TestReadyzCheckIsTimeBounded(t *testing.T) {
	h := newOpsHandler(http.NotFoundHandler(), newMetrics(), func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	})
	h.timeout = 50 * time.Millisecond

	start := time.Now()
	rec := opsGET(t, h, readyPath)
	elapsed := time.Since(start)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
	if elapsed > time.Second {
		t.Fatalf("ready check took %s, want a bounded wait", elapsed)
	}
	if strings.TrimSpace(rec.Body.String()) != notReadyBody {
		t.Fatalf("body = %q, want %q", rec.Body.String(), notReadyBody)
	}
}

func TestMetricsExposeNamedCounters(t *testing.T) {
	h, cleanup := readyOpsHandler(t)
	defer cleanup()

	rec := opsGET(t, h, metricsPath)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); got != metricsType {
		t.Fatalf("Content-Type = %q", got)
	}
	body := rec.Body.String()
	for _, name := range metricNames() {
		if !strings.Contains(body, name) {
			t.Fatalf("metrics missing %s:\n%s", name, body)
		}
		if counterValue(t, body, name) != 0 {
			t.Fatalf("%s = %d, want 0", name, counterValue(t, body, name))
		}
	}
	if strings.Contains(body, "{") {
		t.Fatalf("metrics contained labels:\n%s", body)
	}
}

func TestTokenErrorsIncreaseCounter(t *testing.T) {
	metrics := newMetrics()
	protocol := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != tokenPath {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
	})
	h := newOpsHandler(protocol, metrics, func(context.Context) error { return nil })

	before := opsGET(t, h, metricsPath)
	if counterValue(t, before.Body.String(), metricTokenErrors) != 0 {
		t.Fatalf("token errors = %d, want 0", counterValue(t, before.Body.String(), metricTokenErrors))
	}

	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodPost, tokenPath, strings.NewReader("grant_type=authorization_code&code=stolen-code&client_id=web-app"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.RemoteAddr = "203.0.113.10:54321"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("token status = %d, want 400", rec.Code)
		}
	}

	after := opsGET(t, h, metricsPath)
	if got := counterValue(t, after.Body.String(), metricTokenErrors); got != 2 {
		t.Fatalf("token errors = %d, want 2", got)
	}
}

func TestMetricsOmitRequestIdentifiers(t *testing.T) {
	metrics := newMetrics()
	protocol := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
	})
	h := newOpsHandler(protocol, metrics, func(context.Context) error { return nil })

	req := httptest.NewRequest(http.MethodPost, tokenPath+"?client_id=web-app&login_hint=user@example.com", strings.NewReader("client_id=web-app&username=user@example.com&refresh_token=refresh-secret&code=auth-code"))
	req.Header.Set("Authorization", "Bearer access-token-value")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "198.51.100.20:4444"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	scraped := opsGET(t, h, metricsPath+"?client_id=web-app")
	body := scraped.Body.String()
	for _, leak := range []string{
		"web-app",
		"user@example.com",
		"refresh-secret",
		"auth-code",
		"access-token-value",
		"198.51.100.20",
		"203.0.113.10",
		"192.0.2.1",
		"client_id",
		"login_hint",
	} {
		if strings.Contains(body, leak) {
			t.Fatalf("metrics contained %q:\n%s", leak, body)
		}
	}
}

func TestOpsEndpointsRejectUnsupportedMethods(t *testing.T) {
	h, cleanup := readyOpsHandler(t)
	defer cleanup()

	for _, path := range []string{healthPath, readyPath, metricsPath} {
		for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodHead, http.MethodDelete} {
			req := httptest.NewRequest(method, path, nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusMethodNotAllowed {
				t.Fatalf("%s %s status = %d, want 405", method, path, rec.Code)
			}
			if rec.Header().Get("Allow") != http.MethodGet {
				t.Fatalf("%s %s Allow = %q", method, path, rec.Header().Get("Allow"))
			}
		}
	}
}

func TestProtocolEndpointsUnchanged(t *testing.T) {
	h, cleanup := readyOpsHandler(t)
	defer cleanup()

	disc := opsGET(t, h, "/.well-known/openid-configuration")
	if disc.Code != http.StatusOK {
		t.Fatalf("discovery status = %d", disc.Code)
	}
	if disc.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("discovery Content-Type = %q", disc.Header().Get("Content-Type"))
	}
	var body map[string]any
	if err := json.Unmarshal(disc.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["issuer"] != "https://auth.example.com" {
		t.Fatalf("issuer = %v", body["issuer"])
	}

	jwks := opsGET(t, h, "/jwks")
	if jwks.Code != http.StatusOK {
		t.Fatalf("jwks status = %d", jwks.Code)
	}
	var keysDoc map[string]any
	if err := json.Unmarshal(jwks.Body.Bytes(), &keysDoc); err != nil {
		t.Fatal(err)
	}
	list, _ := keysDoc["keys"].([]any)
	if len(list) != 1 {
		t.Fatalf("keys = %d", len(list))
	}

	req := httptest.NewRequest(http.MethodPost, "/jwks", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /jwks status = %d, want 405", rec.Code)
	}
}

func TestMetricsCountersAreSafeUnderConcurrency(t *testing.T) {
	metrics := newMetrics()
	h := newOpsHandler(http.NotFoundHandler(), metrics, func(context.Context) error { return nil })

	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			metrics.IncFailedLogins()
			metrics.IncTokenErrors()
			metrics.IncCIMDFetchErrors()
			metrics.IncDCRRegistrations()
			metrics.IncRefreshReuseDetections()
			req := httptest.NewRequest(http.MethodGet, metricsPath, nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
		}()
	}
	wg.Wait()

	body := opsGET(t, h, metricsPath).Body.String()
	for _, name := range metricNames() {
		if got := counterValue(t, body, name); got != 50 {
			t.Fatalf("%s = %d, want 50", name, got)
		}
	}
}

func readyOpsHandler(t *testing.T) (http.Handler, func()) {
	t.Helper()
	st, h := readyStoreHandler(t)
	return h, func() { _ = st.Close() }
}

func readyStoreHandler(t *testing.T) (*store.SQLStore, http.Handler) {
	t.Helper()
	dsn := filepath.Join(t.TempDir(), "ops.db")
	st, err := store.Open(t.Context(), "sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Migrate(t.Context()); err != nil {
		_ = st.Close()
		t.Fatal(err)
	}
	master, err := keys.ParseMasterKey(testMasterKeyHex)
	if err != nil {
		_ = st.Close()
		t.Fatal(err)
	}
	defer keys.Zero(master)
	if _, _, err := keys.Generate(t.Context(), st, master, "rs256"); err != nil {
		_ = st.Close()
		t.Fatal(err)
	}
	h := newServeHandler(oidc.New(oidc.Options{
		Issuer: "https://auth.example.com",
		Keys:   st,
	}), st, testMasterKeyHex, newMetrics())
	return st, h
}

func opsGET(t *testing.T, h http.Handler, path string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func metricNames() []string {
	return []string{
		metricFailedLogins,
		metricTokenErrors,
		metricCIMDFetchErrors,
		metricDCRRegistrations,
		metricRefreshReuse,
	}
}

func counterValue(t *testing.T, body, name string) uint64 {
	t.Helper()
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, name+" ") {
			value, err := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, name)), 10, 64)
			if err != nil {
				t.Fatalf("parse %q: %v", line, err)
			}
			return value
		}
	}
	t.Fatalf("counter %s missing from:\n%s", name, body)
	return 0
}

func assertOpsBodyHasNoInternals(t *testing.T, body string) {
	t.Helper()
	lower := strings.ToLower(body)
	for _, leak := range []string{
		"sqlite",
		"mysql",
		"dsn",
		"127.0.0.1",
		"localhost",
		"example.com",
		"version",
		"cannot",
		"error",
		"decrypt",
		"master",
		"signing key",
	} {
		if strings.Contains(lower, leak) {
			t.Fatalf("operations body %q contained %q", body, leak)
		}
	}
}
