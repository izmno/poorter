package clients

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/izmno/poorter/internal/store"
)

func TestDCR01SuccessfulRegistration(t *testing.T) {
	for _, driver := range dcrDrivers() {
		t.Run(driver, func(t *testing.T) {
			env := startDCREnv(t, driver, DCRPolicy{})
			rec := env.post(validLoopbackBody())
			if rec.Code != http.StatusCreated {
				t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
			}
			body := decodeRegister(t, rec)
			if body["client_id"] == nil || body["client_id"] == "" {
				t.Fatal("missing client_id")
			}
			if body["token_endpoint_auth_method"] != "none" {
				t.Fatalf("token_endpoint_auth_method = %v", body["token_endpoint_auth_method"])
			}
			if _, ok := body["client_id_issued_at"]; !ok {
				t.Fatal("missing client_id_issued_at")
			}
		})
	}
}

func TestDCR02NoClientSecret(t *testing.T) {
	for _, driver := range dcrDrivers() {
		t.Run(driver, func(t *testing.T) {
			env := startDCREnv(t, driver, DCRPolicy{})
			rec := env.post(validLoopbackBody())
			if rec.Code != http.StatusCreated {
				t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
			}
			body := decodeRegister(t, rec)
			if _, ok := body["client_secret"]; ok {
				t.Fatal("response included client_secret")
			}
			if _, ok := body["registration_access_token"]; ok {
				t.Fatal("response included registration_access_token")
			}
			listed, err := env.store.ListRegisteredClients(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(listed) != 1 {
				t.Fatalf("stored = %d", len(listed))
			}
			if listed[0].ClientSecretHash != "" || listed[0].RegistrationAccessTokenHash != "" {
				t.Fatal("registration stored a secret or registration token")
			}
		})
	}
}

func TestDCR03SecretAuthMethodRefused(t *testing.T) {
	env := startDCREnv(t, store.DriverSQLite, DCRPolicy{})
	rec := env.post(`{"redirect_uris":["http://127.0.0.1/callback"],"token_endpoint_auth_method":"client_secret_basic"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
	}
	if decodeRegister(t, rec)["error"] != "invalid_client_metadata" {
		t.Fatalf("error = %v", decodeRegister(t, rec)["error"])
	}
}

func TestDCR04UnsupportedGrantsRefused(t *testing.T) {
	env := startDCREnv(t, store.DriverSQLite, DCRPolicy{})
	rec := env.post(`{"redirect_uris":["http://127.0.0.1/callback"],"token_endpoint_auth_method":"none","grant_types":["client_credentials"]}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
	}
	if decodeRegister(t, rec)["error"] != "invalid_client_metadata" {
		t.Fatalf("error = %v", decodeRegister(t, rec)["error"])
	}
	rec = env.post(`{"redirect_uris":["http://127.0.0.1/callback"],"token_endpoint_auth_method":"none","response_types":["token"]}`)
	if rec.Code != http.StatusBadRequest || decodeRegister(t, rec)["error"] != "invalid_client_metadata" {
		t.Fatalf("response type status = %d body %s", rec.Code, rec.Body.String())
	}
}

func TestDCR05RedirectURIPolicy(t *testing.T) {
	for _, driver := range dcrDrivers() {
		t.Run(driver, func(t *testing.T) {
			env := startDCREnv(t, driver, DCRPolicy{})
			for _, uri := range []string{"http://app.example.com/cb", "https://app.example.com/cb"} {
				rec := env.post(`{"redirect_uris":["` + uri + `"],"token_endpoint_auth_method":"none"}`)
				if rec.Code != http.StatusBadRequest {
					t.Fatalf("%s status = %d body %s", uri, rec.Code, rec.Body.String())
				}
				if decodeRegister(t, rec)["error"] != "invalid_redirect_uri" {
					t.Fatalf("%s error = %v", uri, decodeRegister(t, rec)["error"])
				}
			}
			ok := env.post(validLoopbackBody())
			if ok.Code != http.StatusCreated {
				t.Fatalf("loopback status = %d body %s", ok.Code, ok.Body.String())
			}

			allowed := startDCREnv(t, driver, DCRPolicy{RedirectURIAllowlist: []string{dcrAllowlistURI}})
			rec := allowed.post(`{"redirect_uris":["https://app.example.com/callback"],"token_endpoint_auth_method":"none"}`)
			if rec.Code != http.StatusCreated {
				t.Fatalf("allowlisted https status = %d body %s", rec.Code, rec.Body.String())
			}
			frag := env.post(`{"redirect_uris":["http://127.0.0.1/callback#x"],"token_endpoint_auth_method":"none"}`)
			if frag.Code != http.StatusBadRequest || decodeRegister(t, frag)["error"] != "invalid_redirect_uri" {
				t.Fatalf("fragment status = %d body %s", frag.Code, frag.Body.String())
			}
			wild := env.post(`{"redirect_uris":["https://*.example.com/cb"],"token_endpoint_auth_method":"none"}`)
			if wild.Code != http.StatusBadRequest || decodeRegister(t, wild)["error"] != "invalid_redirect_uri" {
				t.Fatalf("wildcard status = %d body %s", wild.Code, wild.Body.String())
			}
			for _, uri := range []string{"https://exämple.com/cb", "https://app.example.com./cb"} {
				bad := env.post(`{"redirect_uris":["` + uri + `"],"token_endpoint_auth_method":"none"}`)
				if bad.Code != http.StatusBadRequest || decodeRegister(t, bad)["error"] != "invalid_redirect_uri" {
					t.Fatalf("%s status = %d body %s", uri, bad.Code, bad.Body.String())
				}
			}
			puny := startDCREnv(t, driver, DCRPolicy{RedirectURIAllowlist: []string{"https://xn--exmple-cua.com/cb"}})
			okPuny := puny.post(`{"redirect_uris":["https://xn--exmple-cua.com/cb"],"token_endpoint_auth_method":"none"}`)
			if okPuny.Code != http.StatusCreated {
				t.Fatalf("punycode status = %d body %s", okPuny.Code, okPuny.Body.String())
			}
		})
	}
}

func TestDCR06MissingRedirectURIs(t *testing.T) {
	env := startDCREnv(t, store.DriverSQLite, DCRPolicy{})
	rec := env.post(`{"client_name":"Example"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
	}
	if decodeRegister(t, rec)["error"] != "invalid_redirect_uri" {
		t.Fatalf("error = %v", decodeRegister(t, rec)["error"])
	}
	empty := env.post(`{"client_name":"Example","redirect_uris":[]}`)
	if empty.Code != http.StatusBadRequest || decodeRegister(t, empty)["error"] != "invalid_redirect_uri" {
		t.Fatalf("empty redirects status = %d body %s", empty.Code, empty.Body.String())
	}
}

func TestDCR07RegisteredIDsAreNotURLs(t *testing.T) {
	env := startDCREnv(t, store.DriverSQLite, DCRPolicy{RateLimit: 200, RateLimitSet: true})
	for i := 0; i < 100; i++ {
		rec := env.post(validLoopbackBody())
		if rec.Code != http.StatusCreated {
			t.Fatalf("registration %d status = %d body %s", i, rec.Code, rec.Body.String())
		}
		id, _ := decodeRegister(t, rec)["client_id"].(string)
		if strings.HasPrefix(id, "https://") {
			t.Fatalf("client_id %q starts with https://", id)
		}
	}
}

func TestDCR08ExpiryOfUnusedRegistrations(t *testing.T) {
	for _, driver := range dcrDrivers() {
		t.Run(driver, func(t *testing.T) {
			env := startDCREnv(t, driver, DCRPolicy{})
			rec := env.post(validLoopbackBody())
			if rec.Code != http.StatusCreated {
				t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
			}
			id := decodeRegister(t, rec)["client_id"].(string)
			env.clock.Advance(31 * 24 * time.Hour)
			if _, err := env.resolver.Resolve(context.Background(), id); err == nil {
				t.Fatal("expired client still resolved")
			}
			result := env.resolver.Authorize(context.Background(), id, dcrLoopbackURI)
			if !result.ErrorPage || result.Location != "" {
				t.Fatalf("authorize = %+v", result)
			}

			custom := startDCREnv(t, driver, DCRPolicy{UnusedExpiry: time.Hour, UnusedExpirySet: true})
			created := custom.post(validLoopbackBody())
			customID := decodeRegister(t, created)["client_id"].(string)
			custom.clock.Advance(2 * time.Hour)
			if _, err := custom.resolver.Resolve(context.Background(), customID); err == nil {
				t.Fatal("client unused past configured expiry still resolved")
			}
		})
	}
}

func TestDCR09CleanupRemovesExpiredRegistrations(t *testing.T) {
	for _, driver := range dcrDrivers() {
		t.Run(driver, func(t *testing.T) {
			env := startDCREnv(t, driver, DCRPolicy{})
			rec := env.post(validLoopbackBody())
			id := decodeRegister(t, rec)["client_id"].(string)
			env.clock.Advance(31 * 24 * time.Hour)
			if CleanupInterval() > 24*time.Hour {
				t.Fatalf("cleanup interval = %s", CleanupInterval())
			}
			if _, err := env.resolver.CleanupExpired(context.Background()); err != nil {
				t.Fatal(err)
			}
			listed, err := env.store.ListRegisteredClients(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(listed) != 0 {
				t.Fatalf("expired registration %s is still stored", id)
			}
		})
	}
}

func TestDCR10RateLimitPerClientAddress(t *testing.T) {
	st := migratedDCRStore(t, store.DriverSQLite)
	handler := NewRegistrationHandler(RegistrationOptions{
		Policy: DCRPolicy{Enabled: true, EnabledSet: true},
		Store:  st,
	})
	var last *httptest.ResponseRecorder
	for i := 0; i < 11; i++ {
		req := httptest.NewRequest(http.MethodPost, "/register", strings.NewReader(validLoopbackBody()))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "192.0.2.10:9999"
		last = httptest.NewRecorder()
		handler.ServeHTTP(last, req)
	}
	if last.Code != http.StatusTooManyRequests {
		t.Fatalf("11th status = %d body %s", last.Code, last.Body.String())
	}
	if last.Header().Get("Retry-After") == "" {
		t.Fatal("missing Retry-After")
	}
}

func TestDCRDuplicateJSONKeysRejected(t *testing.T) {
	env := startDCREnv(t, store.DriverSQLite, DCRPolicy{})
	cases := []struct {
		name string
		body string
	}{
		{
			name: "exact",
			body: `{"redirect_uris":["javascript:alert(1)"],"redirect_uris":["http://127.0.0.1/callback"],"token_endpoint_auth_method":"none"}`,
		},
		{
			name: "case variant",
			body: `{"redirect_uris":["javascript:alert(1)"],"Redirect_uris":["http://127.0.0.1/callback"],"token_endpoint_auth_method":"none"}`,
		},
		{
			name: "unicode escape and case",
			body: `{"redirect_uri\u0073":["javascript:alert(1)"],"Redirect_uris":["http://127.0.0.1/callback"],"token_endpoint_auth_method":"none"}`,
		},
		{
			name: "long s fold",
			body: "{\"redirect_uriſ\":[\"javascript:alert(1)\"],\"redirect_uris\":[\"http://127.0.0.1/callback\"],\"token_endpoint_auth_method\":\"none\"}",
		},
		{
			name: "kelvin fold",
			body: "{\"redirect_uris\":[\"http://127.0.0.1/callback\"],\"token_endpoint_auth_method\":\"none\",\"Key\":true,\"key\":false}",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := env.post(tc.body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
			}
			if decodeRegister(t, rec)["error"] != "invalid_client_metadata" {
				t.Fatalf("error = %v", decodeRegister(t, rec)["error"])
			}
		})
	}
	listed, err := env.store.ListRegisteredClients(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 0 {
		t.Fatal("duplicate-key registration was stored")
	}
	unknown := env.post(`{"redirect_uris":["http://127.0.0.1/callback"],"token_endpoint_auth_method":"none","software_id":"example-mcp"}`)
	if unknown.Code != http.StatusCreated {
		t.Fatalf("unknown field status = %d body %s", unknown.Code, unknown.Body.String())
	}
}

func TestJSONKeyFoldMatchesEncodingJSON(t *testing.T) {
	pairs := [][2]string{
		{"redirect_uris", "Redirect_uris"},
		{"redirect_uris", "redirect_uri\u0073"},
		{"redirect_uris", "redirect_uriſ"},
		{"key", "Key"},
		{"status", "ſtatus"},
	}
	for _, pair := range pairs {
		if !strings.EqualFold(pair[0], pair[1]) {
			t.Fatalf("EqualFold(%q, %q) = false", pair[0], pair[1])
		}
		var decoded map[string]any
		body := `{"` + pair[1] + `":true}`
		if err := json.Unmarshal([]byte(body), &decoded); err != nil {
			t.Fatal(err)
		}
	}
	var req registrationRequest
	body := []byte(`{"Redirect_uris":["http://127.0.0.1/callback"]}`)
	if err := json.Unmarshal(body, &req); err != nil {
		t.Fatal(err)
	}
	if len(req.RedirectURIs) != 1 || req.RedirectURIs[0] != "http://127.0.0.1/callback" {
		t.Fatalf("encoding/json did not fold Redirect_uris: %+v", req.RedirectURIs)
	}
}

func TestDCR11SwitchAndDefault(t *testing.T) {
	for _, driver := range dcrDrivers() {
		t.Run(driver, func(t *testing.T) {
			disabled := startDCREnv(t, driver, DCRPolicy{Enabled: false, EnabledSet: true})
			rec := disabled.post(validLoopbackBody())
			if rec.Code != http.StatusNotFound {
				t.Fatalf("disabled status = %d", rec.Code)
			}
			listed, err := disabled.store.ListRegisteredClients(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(listed) != 0 {
				t.Fatal("disabled registration stored a client")
			}
			omitted := startDCREnv(t, driver, DCRPolicy{EnabledSet: false, RateLimit: 1000, RateLimitSet: true})
			omitted.handler = NewRegistrationHandler(RegistrationOptions{Policy: DCRPolicy{}, Store: omitted.store, Now: omitted.clock.Now})
			rec = omitted.post(validLoopbackBody())
			if rec.Code != http.StatusNotFound {
				t.Fatalf("omitted status = %d", rec.Code)
			}
			listed, err = omitted.store.ListRegisteredClients(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(listed) != 0 {
				t.Fatal("unconfigured registration stored a client")
			}

			enabled := startDCREnv(t, driver, DCRPolicy{Enabled: true, EnabledSet: true})
			ok := enabled.post(validLoopbackBody())
			if ok.Code != http.StatusCreated {
				t.Fatalf("enabled status = %d body %s", ok.Code, ok.Body.String())
			}
		})
	}
}

func TestDCR14StaticAndCIMDClientsUnchanged(t *testing.T) {
	TestCIMD14StaticClientsUnchangedThroughResolver(t)
	reg, err := NewRegistry([]Client{{
		ID:           "web-app",
		RedirectURIs: []string{"https://app.example.com/callback"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	res, err := NewResolver(ResolverOptions{Static: reg, Policy: Policy{}, DCR: DCRPolicy{Enabled: true, EnabledSet: true}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := res.Resolve(context.Background(), "web-app")
	if err != nil {
		t.Fatal(err)
	}
	if !got.PreApproved {
		t.Fatal("static client lost pre-approval")
	}
}

func TestDCR15LegacyDocumentation(t *testing.T) {
	root, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	text, err := os.ReadFile(filepath.Join(root, "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	body := string(text)
	if !strings.Contains(strings.ToLower(body), "legacy") {
		t.Fatal("README.md does not describe dynamic client registration as legacy")
	}
	if !strings.Contains(body, "dcr.enabled") || !strings.Contains(body, "false") {
		t.Fatal("README.md does not state that dcr.enabled defaults to false")
	}
	if !strings.Contains(body, "dcr.enabled: true") {
		t.Fatal("README.md does not state that the operator enables registration with dcr.enabled: true")
	}
}

func TestDCRRejectsSpoofingClientNames(t *testing.T) {
	env := startDCREnv(t, store.DriverSQLite, DCRPolicy{})
	longName := strings.Repeat("a", maxClientNameRunes+1)
	rec := env.post(registerJSON(t, map[string]any{
		"client_name":                longName,
		"redirect_uris":              []string{dcrLoopbackURI},
		"token_endpoint_auth_method": "none",
	}))
	if rec.Code != http.StatusBadRequest || decodeRegister(t, rec)["error"] != "invalid_client_metadata" {
		t.Fatalf("overlong name status = %d body %s", rec.Code, rec.Body.String())
	}
	ctrl := env.post("{\"client_name\":\"Evil\\nApp\",\"redirect_uris\":[\"http://127.0.0.1/callback\"],\"token_endpoint_auth_method\":\"none\"}")
	if ctrl.Code != http.StatusBadRequest || decodeRegister(t, ctrl)["error"] != "invalid_client_metadata" {
		t.Fatalf("control name status = %d body %s", ctrl.Code, ctrl.Body.String())
	}
}

func TestDCRRegisterLimiterEvictsOldestAddress(t *testing.T) {
	limiter := newIPLimiter(1, time.Minute)
	limiter.maxIPs = 2
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	if ok, _ := limiter.allow("192.0.2.1", now); !ok {
		t.Fatal("first address was limited")
	}
	if ok, _ := limiter.allow("192.0.2.2", now); !ok {
		t.Fatal("second address was limited")
	}
	if ok, _ := limiter.allow("192.0.2.3", now); !ok {
		t.Fatal("third address was limited")
	}
	if len(limiter.hits) != 2 {
		t.Fatalf("tracked addresses = %d, want 2", len(limiter.hits))
	}
}
