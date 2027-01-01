package clients

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/izmno/poorter/internal/store"

	_ "github.com/go-mysql-org/go-mysql/driver"
	_ "modernc.org/sqlite"
)

const (
	dcrTestIssuer   = "https://auth.example.com"
	dcrLoopbackURI  = "http://127.0.0.1/callback"
	dcrAllowlistURI = "https://app.example.com/callback"
)

type dcrClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *dcrClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *dcrClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type dcrEnv struct {
	t        *testing.T
	store    *store.SQLStore
	clock    *dcrClock
	handler  *RegistrationHandler
	resolver *Resolver
	policy   DCRPolicy
}

func startDCREnv(t *testing.T, driver string, policy DCRPolicy) *dcrEnv {
	t.Helper()
	st := migratedDCRStore(t, driver)
	clock := &dcrClock{now: time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)}
	if !policy.EnabledSet {
		policy.Enabled = true
		policy.EnabledSet = true
	}
	if policy.RateLimit == 0 {
		policy.RateLimit = 1000
		policy.RateLimitSet = true
	}
	handler := NewRegistrationHandler(RegistrationOptions{
		Policy: policy,
		Store:  st,
		Now:    clock.Now,
	})
	resolver, err := NewResolver(ResolverOptions{
		Registered: st,
		DCR:        policy,
		Clock:      clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &dcrEnv{t: t, store: st, clock: clock, handler: handler, resolver: resolver, policy: NormalizeDCRPolicy(policy)}
}

func (e *dcrEnv) post(body string) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/register", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "192.0.2.10:1234"
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

func (e *dcrEnv) postFrom(addr, body string) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/register", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = addr
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

func decodeRegister(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode %q: %v", rec.Body.String(), err)
	}
	return body
}

func validLoopbackBody() string {
	return `{"client_name":"Example","redirect_uris":["http://127.0.0.1/callback"],"token_endpoint_auth_method":"none"}`
}

func migratedDCRStore(t *testing.T, driver string) *store.SQLStore {
	t.Helper()
	dsn := filepath.Join(t.TempDir(), "dcr.db")
	if driver == store.DriverMySQL {
		dsn = newDCRMySQLDatabase(t)
	}
	st, err := store.Open(context.Background(), driver, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	return st
}

func newDCRMySQLDatabase(t *testing.T) string {
	t.Helper()
	adminDSN := os.Getenv("POORTER_TEST_MYSQL_DSN")
	if adminDSN == "" {
		adminDSN = "root:poorter@tcp(127.0.0.1:3306)/"
	}
	admin, err := sql.Open("mysql", adminDSN)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := admin.PingContext(ctx); err != nil {
		_ = admin.Close()
		if os.Getenv("CI") != "" {
			t.Fatalf("MySQL is required in CI: %v", err)
		}
		t.Skip("MySQL is not available")
	}
	name := fmt.Sprintf("poorter_dcr_%d", time.Now().UnixNano())
	if _, err := admin.Exec("CREATE DATABASE `" + name + "`"); err != nil {
		_ = admin.Close()
		t.Fatalf("create database: %v", err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec("DROP DATABASE IF EXISTS `" + name + "`")
		_ = admin.Close()
	})
	if strings.HasSuffix(adminDSN, "/") {
		return adminDSN + name
	}
	return strings.TrimRight(adminDSN, "/") + "/" + name
}

func dcrDrivers() []string {
	return []string{store.DriverSQLite, store.DriverMySQL}
}

func registerJSON(t *testing.T, v any) string {
	t.Helper()
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(v); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}
