package oidc

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/izmno/poorter/internal/keys"
	"github.com/izmno/poorter/internal/store"

	_ "github.com/go-mysql-org/go-mysql/driver"
	_ "modernc.org/sqlite"
)

const testIssuer = "https://auth.example.com"

func TestDiscoveryDocument(t *testing.T) {
	h := New(Options{Issuer: testIssuer, Keys: staticKeys{}})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, discoveryPath, nil)
	req.Host = "evil.example.com"
	req.Header.Set("X-Forwarded-Host", "evil.example.com")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); got != jsonContentType {
		t.Fatalf("Content-Type = %q", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != cacheControl {
		t.Fatalf("Cache-Control = %q", got)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"issuer", "jwks_uri", "subject_types_supported", "id_token_signing_alg_values_supported"} {
		if _, ok := body[key]; !ok {
			t.Fatalf("missing %s", key)
		}
	}
	if body["issuer"] != testIssuer {
		t.Fatalf("issuer = %v", body["issuer"])
	}
	if body["jwks_uri"] != testIssuer+"/jwks" {
		t.Fatalf("jwks_uri = %v", body["jwks_uri"])
	}
	assertStringList(t, body["code_challenge_methods_supported"], []string{"S256"})
	assertContainsAll(t, body["scopes_supported"], []string{"openid", "profile", "email", "offline_access"})
	for _, missing := range []string{
		"authorization_endpoint", "token_endpoint", "userinfo_endpoint", "revocation_endpoint", "registration_endpoint", "end_session_endpoint",
		"response_types_supported", "grant_types_supported", "token_endpoint_auth_methods_supported",
	} {
		if _, ok := body[missing]; ok {
			t.Fatalf("discovery listed %s", missing)
		}
	}
	if body["client_id_metadata_document_supported"] != true {
		t.Fatalf("client_id_metadata_document_supported = %v", body["client_id_metadata_document_supported"])
	}
}

func TestUnsupportedMethods(t *testing.T) {
	h := New(Options{Issuer: testIssuer, Keys: staticKeys{}})
	for _, path := range []string{discoveryPath, metadataPath, jwksPath} {
		for _, method := range []string{http.MethodPost, http.MethodHead, http.MethodPut} {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(method, path, nil)
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusMethodNotAllowed {
				t.Fatalf("%s %s status = %d, want 405", method, path, rec.Code)
			}
		}
	}
}

func TestJWKSPublishesPublicKeysOnly(t *testing.T) {
	for _, alg := range []string{"rs256", "es256", "eddsa"} {
		t.Run(alg, func(t *testing.T) {
			for _, tc := range oidcDSNs(t) {
				t.Run(tc.driver, func(t *testing.T) {
					st, master := migratedStore(t, tc.driver, tc.dsn)
					if _, _, err := keys.Generate(context.Background(), st, master, alg); err != nil {
						t.Fatal(err)
					}
					h := New(Options{Issuer: testIssuer, Keys: st})
					rec := httptest.NewRecorder()
					h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, jwksPath, nil))
					if rec.Code != http.StatusOK {
						t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
					}
					if got := rec.Header().Get("Content-Type"); got != jsonContentType {
						t.Fatalf("Content-Type = %q", got)
					}
					if got := rec.Header().Get("Cache-Control"); got != cacheControl {
						t.Fatalf("Cache-Control = %q", got)
					}
					assertJWKSPublicOnly(t, rec.Body.Bytes(), 1, wantAlg(alg))
				})
			}
		})
	}
}

func TestJWKSPublishesNextKeyAfterRotate(t *testing.T) {
	for _, tc := range oidcDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			st, master := migratedStore(t, tc.driver, tc.dsn)
			activeKID, _, err := keys.Generate(context.Background(), st, master, "rs256")
			if err != nil {
				t.Fatal(err)
			}
			h := New(Options{Issuer: testIssuer, Keys: st})
			before := fetchJWKS(t, h)
			if len(before) != 1 {
				t.Fatalf("before rotate keys = %d", len(before))
			}
			nextKID, _, promoted, err := keys.Rotate(context.Background(), st, master, "rs256")
			if err != nil {
				t.Fatal(err)
			}
			if promoted {
				t.Fatal("first rotate promoted a key")
			}
			after := fetchJWKS(t, h)
			if len(after) != 2 {
				t.Fatalf("after rotate keys = %d", len(after))
			}
			if !jwksHasKID(after, activeKID) || !jwksHasKID(after, nextKID) {
				t.Fatalf("jwks kids = %v, want %s and %s", kidsOf(after), activeKID, nextKID)
			}
			stored, err := st.ListSigningKeys(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			var signing string
			for _, key := range stored {
				if key.Signing {
					signing = key.Kid
				}
			}
			if signing != activeKID {
				t.Fatalf("signing key = %s, want %s", signing, activeKID)
			}
		})
	}
}

func TestRetiredKeyStaysPublishedDuringOverlap(t *testing.T) {
	for _, tc := range oidcDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			st, master := migratedStore(t, tc.driver, tc.dsn)
			oldKID, _, err := keys.Generate(context.Background(), st, master, "rs256")
			if err != nil {
				t.Fatal(err)
			}
			nextKID, _, promoted, err := keys.Rotate(context.Background(), st, master, "rs256")
			if err != nil {
				t.Fatal(err)
			}
			if promoted {
				t.Fatal("first rotate promoted a key")
			}
			activated, _, promoted, err := keys.Rotate(context.Background(), st, master, "rs256")
			if err != nil {
				t.Fatal(err)
			}
			if !promoted || activated != nextKID {
				t.Fatalf("second rotate promoted=%v kid=%s, want %s", promoted, activated, nextKID)
			}
			records, err := st.ListPublishedKeyRecords(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			var retiredAt time.Time
			for _, record := range records {
				if record.Kid == oldKID {
					retiredAt = record.RetiredAt
				}
				if record.Kid == nextKID && !record.Signing {
					t.Fatal("promoted key is not signing")
				}
			}
			if retiredAt.IsZero() {
				t.Fatal("second rotate did not record a retirement time")
			}

			during := retiredAt.Add(5 * time.Minute)
			h := New(Options{
				Issuer:  testIssuer,
				Keys:    st,
				Overlap: 10 * time.Minute,
				Now:     func() time.Time { return during },
			})
			got := fetchJWKS(t, h)
			if !jwksHasKID(got, oldKID) {
				t.Fatalf("retired key missing during overlap: %v", kidsOf(got))
			}

			after := retiredAt.Add(11 * time.Minute)
			h = New(Options{
				Issuer:  testIssuer,
				Keys:    st,
				Overlap: 10 * time.Minute,
				Now:     func() time.Time { return after },
			})
			got = fetchJWKS(t, h)
			if jwksHasKID(got, oldKID) {
				t.Fatalf("retired key still published after overlap: %v", kidsOf(got))
			}
			if !jwksHasKID(got, nextKID) {
				t.Fatalf("active key missing after overlap: %v", kidsOf(got))
			}
		})
	}
}

func TestConcurrentJWKSReadsStayComplete(t *testing.T) {
	st, master := migratedStore(t, store.DriverSQLite, filepath.Join(t.TempDir(), "conc.db"))
	if _, _, err := keys.Generate(context.Background(), st, master, "rs256"); err != nil {
		t.Fatal(err)
	}
	h := New(Options{Issuer: testIssuer, Keys: st})
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, jwksPath, nil))
			if rec.Code != http.StatusOK {
				errs <- fmt.Errorf("status %d", rec.Code)
				return
			}
			var doc jwksDocument
			if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
				errs <- err
				return
			}
			if len(doc.Keys) != 1 || doc.Keys[0].N == "" || doc.Keys[0].Kid == "" {
				errs <- fmt.Errorf("partial key: %+v", doc.Keys)
			}
		}()
	}
	if _, _, _, err := keys.Rotate(context.Background(), st, master, "rs256"); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

func TestPathIssuerServesPrefixedRoutes(t *testing.T) {
	issuer := "https://auth.example.com/poorter"
	h := New(Options{Issuer: issuer, Keys: staticKeys{}})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/poorter"+discoveryPath, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["issuer"] != issuer {
		t.Fatalf("issuer = %v", body["issuer"])
	}
	if body["jwks_uri"] != issuer+"/jwks" {
		t.Fatalf("jwks_uri = %v", body["jwks_uri"])
	}
}

type staticKeys struct {
	records []store.PublishedKeyRecord
}

func (s staticKeys) ListPublishedKeyRecords(context.Context) ([]store.PublishedKeyRecord, error) {
	return s.records, nil
}

func fetchJWKS(t *testing.T, h *Handler) []jwk {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, jwksPath, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("jwks status = %d body %s", rec.Code, rec.Body.String())
	}
	assertNoPrivateMembers(t, rec.Body.Bytes())
	var doc jwksDocument
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Keys
}

func assertJWKSPublicOnly(t *testing.T, raw []byte, wantCount int, alg string) {
	t.Helper()
	assertNoPrivateMembers(t, raw)
	var doc jwksDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Keys) != wantCount {
		t.Fatalf("keys = %d, want %d", len(doc.Keys), wantCount)
	}
	for _, key := range doc.Keys {
		if key.Kid == "" || key.Use != "sig" || key.Alg != alg {
			t.Fatalf("key = %+v", key)
		}
		switch alg {
		case "RS256":
			if key.Kty != "RSA" || key.N == "" || key.E == "" {
				t.Fatalf("RSA key = %+v", key)
			}
		case "ES256":
			if key.Kty != "EC" || key.Crv != "P-256" || key.X == "" || key.Y == "" {
				t.Fatalf("EC key = %+v", key)
			}
		case "EdDSA":
			if key.Kty != "OKP" || key.Crv != "Ed25519" || key.X == "" {
				t.Fatalf("OKP key = %+v", key)
			}
		}
	}
}

func assertNoPrivateMembers(t *testing.T, raw []byte) {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatal(err)
	}
	keys, _ := body["keys"].([]any)
	for _, item := range keys {
		obj, _ := item.(map[string]any)
		for _, private := range []string{"d", "p", "q", "dp", "dq", "qi", "k"} {
			if _, ok := obj[private]; ok {
				t.Fatalf("jwks contained private member %s", private)
			}
		}
	}
	lower := strings.ToLower(string(raw))
	if strings.Contains(lower, "private") || strings.Contains(string(raw), "BEGIN ") {
		t.Fatal("jwks body contained private key material")
	}
}

func assertStringList(t *testing.T, got any, want []string) {
	t.Helper()
	list, ok := got.([]any)
	if !ok {
		t.Fatalf("value = %T, want list", got)
	}
	if len(list) != len(want) {
		t.Fatalf("list = %v, want %v", list, want)
	}
	for i, item := range want {
		if list[i] != item {
			t.Fatalf("list = %v, want %v", list, want)
		}
	}
}

func assertContainsAll(t *testing.T, got any, want []string) {
	t.Helper()
	list, ok := got.([]any)
	if !ok {
		t.Fatalf("value = %T, want list", got)
	}
	have := map[string]bool{}
	for _, item := range list {
		s, _ := item.(string)
		have[s] = true
	}
	for _, item := range want {
		if !have[item] {
			t.Fatalf("list %v missing %s", list, item)
		}
	}
}

func jwksHasKID(keys []jwk, kid string) bool {
	for _, key := range keys {
		if key.Kid == kid {
			return true
		}
	}
	return false
}

func kidsOf(keys []jwk) []string {
	out := make([]string, 0, len(keys))
	for _, key := range keys {
		out = append(out, key.Kid)
	}
	return out
}

func wantAlg(alg string) string {
	switch alg {
	case "es256":
		return "ES256"
	case "eddsa":
		return "EdDSA"
	default:
		return "RS256"
	}
}

func migratedStore(t *testing.T, driver, dsn string) (*store.SQLStore, []byte) {
	t.Helper()
	st, err := store.Open(context.Background(), driver, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	master := make([]byte, 32)
	for i := range master {
		master[i] = byte(i + 3)
	}
	t.Cleanup(func() { keys.Zero(master) })
	return st, master
}

type oidcDSN struct {
	driver string
	dsn    string
}

func oidcDSNs(t *testing.T) []oidcDSN {
	t.Helper()
	return []oidcDSN{
		{driver: store.DriverSQLite, dsn: filepath.Join(t.TempDir(), "oidc.db")},
		{driver: store.DriverMySQL, dsn: newOIDCMySQLDatabase(t)},
	}
}

func newOIDCMySQLDatabase(t *testing.T) string {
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
	name := fmt.Sprintf("poorter_oidc_%d", time.Now().UnixNano())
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

func TestDiscoveryAuthorizationEndpoint(t *testing.T) {
	h := New(Options{Issuer: testIssuer, Keys: staticKeys{}})
	if err := h.Register(Endpoint{
		Kind:          Authorization,
		Path:          "/authorize",
		Handler:       http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}),
		ResponseTypes: []string{"code"},
	}); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{discoveryPath, metadataPath} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Host = "evil.example.com"
		h.ServeHTTP(rec, req)
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if body["authorization_endpoint"] != testIssuer+"/authorize" {
			t.Fatalf("%s authorization_endpoint = %v", path, body["authorization_endpoint"])
		}
		assertStringList(t, body["response_types_supported"], []string{"code"})
		assertStringList(t, body["code_challenge_methods_supported"], []string{"S256"})
	}
}

func TestDiscoveryRepeatedGETIsStable(t *testing.T) {
	h := New(Options{Issuer: testIssuer, Keys: staticKeys{}})
	first := httptest.NewRecorder()
	h.ServeHTTP(first, httptest.NewRequest(http.MethodGet, discoveryPath, nil))
	second := httptest.NewRecorder()
	h.ServeHTTP(second, httptest.NewRequest(http.MethodGet, discoveryPath, nil))
	if first.Body.String() != second.Body.String() {
		t.Fatal("repeated discovery GET changed")
	}
	_, _ = io.Copy(io.Discard, first.Result().Body)
}
