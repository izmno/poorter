package connectors

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/izmno/poorter/internal/limit"
	"github.com/izmno/poorter/internal/store"
)

func TestLIM01CallbackBodyLimit(t *testing.T) {
	env := startEnv(t, store.DriverSQLite)
	req := httptest.NewRequest(http.MethodGet, "/callback/corp?code=a&state=b", strings.NewReader(strings.Repeat("a", limit.DefaultBody+1)))
	rec := httptest.NewRecorder()
	env.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d", rec.Code)
	}
}

func TestLIM03CallbackDefaultRateLimit(t *testing.T) {
	env := startEnv(t, store.DriverSQLite)
	var last *httptest.ResponseRecorder
	for i := 0; i < limit.DefaultCallbackRate+1; i++ {
		req := httptest.NewRequest(http.MethodGet, "/callback/corp?code=a&state=b", nil)
		last = httptest.NewRecorder()
		env.handler.ServeHTTP(last, req)
	}
	if last.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d", last.Code)
	}
	if last.Header().Get("Retry-After") == "" {
		t.Fatal("missing Retry-After")
	}
}
