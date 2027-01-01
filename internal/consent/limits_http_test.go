package consent

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/izmno/poorter/internal/limit"
	"github.com/izmno/poorter/internal/store"
)

func TestLIM01ConsentBodyLimit(t *testing.T) {
	env := startEnv(t, store.DriverSQLite, otherClient())
	req := httptest.NewRequest(http.MethodPost, "/consent", strings.NewReader(strings.Repeat("a", limit.DefaultBody+1)))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	env.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d", rec.Code)
	}
}

func TestLIM03ConsentDefaultRateLimit(t *testing.T) {
	env := startEnv(t, store.DriverSQLite, otherClient())
	var last *httptest.ResponseRecorder
	for i := 0; i < limit.DefaultConsentRate+1; i++ {
		req := httptest.NewRequest(http.MethodPost, "/consent", strings.NewReader("decision=approve"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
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
