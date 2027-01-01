package oidc

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

const (
	testCORSOrigin = "https://app.example.com"
	testEvilOrigin = "https://evil.example.com"
)

func TestMetadataEndpointReturnsJSON(t *testing.T) {
	h := New(Options{Issuer: testIssuer, Keys: staticKeys{}})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, metadataPath, nil)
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
	if got := rec.Header().Get("Vary"); got != "Origin" {
		t.Fatalf("Vary = %q, want Origin", got)
	}
}

func TestRES09MetadataAdvertisesIss(t *testing.T) {
	h := New(Options{Issuer: testIssuer, Keys: staticKeys{}})
	for _, path := range []string{metadataPath, discoveryPath} {
		body := fetchJSON(t, h, path)
		if body["authorization_response_iss_parameter_supported"] != true {
			t.Fatalf("%s authorization_response_iss_parameter_supported = %v", path, body["authorization_response_iss_parameter_supported"])
		}
	}
}

func TestMetadataMatchesOIDCDiscovery(t *testing.T) {
	h := New(Options{Issuer: testIssuer, Keys: staticKeys{}})
	discovery := fetchJSON(t, h, discoveryPath)
	metadata := fetchJSON(t, h, metadataPath)
	if !reflect.DeepEqual(discovery, metadata) {
		t.Fatalf("metadata = %v, discovery = %v", metadata, discovery)
	}
}

func TestMetadataPathInsertion(t *testing.T) {
	issuer := "https://auth.example.com/tenant1"
	h := New(Options{Issuer: issuer, Keys: staticKeys{}})

	ok := httptest.NewRecorder()
	h.ServeHTTP(ok, httptest.NewRequest(http.MethodGet, metadataPath+"/tenant1", nil))
	if ok.Code != http.StatusOK {
		t.Fatalf("matching insertion path status = %d", ok.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(ok.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["issuer"] != issuer {
		t.Fatalf("issuer = %v", body["issuer"])
	}

	missing := httptest.NewRecorder()
	h.ServeHTTP(missing, httptest.NewRequest(http.MethodGet, metadataPath+"/tenant2", nil))
	if missing.Code != http.StatusNotFound {
		t.Fatalf("other insertion path status = %d, want 404", missing.Code)
	}

	root := httptest.NewRecorder()
	h.ServeHTTP(root, httptest.NewRequest(http.MethodGet, metadataPath, nil))
	if root.Code != http.StatusOK {
		t.Fatalf("root metadata status = %d", root.Code)
	}

	post := httptest.NewRecorder()
	h.ServeHTTP(post, httptest.NewRequest(http.MethodPost, metadataPath+"/tenant1", nil))
	if post.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST insertion path status = %d, want 405", post.Code)
	}
}

func TestMetadataListsPKCEAndPublicClientAuth(t *testing.T) {
	h := New(Options{Issuer: testIssuer, Keys: staticKeys{}})
	body := fetchJSON(t, h, metadataPath)
	assertStringList(t, body["code_challenge_methods_supported"], []string{"S256"})
	if _, ok := body["token_endpoint_auth_methods_supported"]; ok {
		t.Fatal("metadata listed token_endpoint_auth_methods_supported before the token endpoint was registered")
	}
	if _, ok := body["grant_types_supported"]; ok {
		t.Fatal("metadata listed grant_types_supported before the token endpoint was registered")
	}

	if err := h.Register(fakeTokenEndpoint([]string{"authorization_code"}, []string{"none"}, nil)); err != nil {
		t.Fatal(err)
	}
	body = fetchJSON(t, h, metadataPath)
	assertStringList(t, body["token_endpoint_auth_methods_supported"], []string{"none"})
	assertStringList(t, body["grant_types_supported"], []string{"authorization_code"})
	if body["token_endpoint"] != testIssuer+"/token" {
		t.Fatalf("token_endpoint = %v", body["token_endpoint"])
	}
}

func TestRegisteredTokenEndpointPublishesDeclaredCapabilities(t *testing.T) {
	h := New(Options{Issuer: testIssuer, Keys: staticKeys{}})
	reached := false
	if err := h.Register(Endpoint{
		Kind:        Token,
		Path:        "/token",
		Handler:     http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached = true; w.WriteHeader(http.StatusNoContent) }),
		GrantTypes:  []string{"authorization_code"},
		AuthMethods: []string{"none"},
	}); err != nil {
		t.Fatal(err)
	}

	body := fetchJSON(t, h, metadataPath)
	assertStringList(t, body["grant_types_supported"], []string{"authorization_code"})
	assertStringList(t, body["token_endpoint_auth_methods_supported"], []string{"none"})
	if _, ok := body["authorization_endpoint"]; ok {
		t.Fatal("token registration published authorization_endpoint")
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/token", nil))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("POST /token status = %d", rec.Code)
	}
	if !reached {
		t.Fatal("POST /token did not reach the registered handler")
	}
}

func TestRegisterRefusesInvalidOrDuplicateEndpoints(t *testing.T) {
	h := New(Options{Issuer: testIssuer, Keys: staticKeys{}})
	handler := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	if err := h.Register(Endpoint{Kind: Token, Path: "/token", GrantTypes: []string{"authorization_code"}, AuthMethods: []string{"none"}}); err == nil {
		t.Fatal("registration without a handler succeeded")
	}
	if err := h.Register(Endpoint{Kind: Token, Path: "/token", Handler: handler, GrantTypes: []string{""}, AuthMethods: []string{"none"}}); err == nil {
		t.Fatal("registration with an empty grant type succeeded")
	}
	if err := h.Register(Endpoint{Kind: Token, Path: "/token", Handler: handler, GrantTypes: []string{"password"}, AuthMethods: []string{"none"}}); err == nil {
		t.Fatal("registration with an unknown grant type succeeded")
	}
	if err := h.Register(Endpoint{Kind: Token, Path: "/token", Handler: handler, AuthMethods: []string{"none"}}); err == nil {
		t.Fatal("registration with empty grant types succeeded")
	}
	if err := h.Register(fakeTokenEndpoint([]string{"authorization_code"}, []string{"none"}, handler)); err != nil {
		t.Fatal(err)
	}
	if err := h.Register(fakeTokenEndpoint([]string{"authorization_code"}, []string{"none"}, handler)); err == nil {
		t.Fatal("duplicate registration succeeded")
	}
}

func TestRegisteredEndpointsPublishMetadata(t *testing.T) {
	h := New(Options{Issuer: testIssuer, Keys: staticKeys{}})
	if err := h.Register(Endpoint{
		Kind:          Authorization,
		Path:          "/authorize",
		Handler:       http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}),
		ResponseTypes: []string{"code"},
	}); err != nil {
		t.Fatal(err)
	}
	body := fetchJSON(t, h, discoveryPath)
	if body["authorization_endpoint"] != testIssuer+"/authorize" {
		t.Fatalf("authorization_endpoint = %v", body["authorization_endpoint"])
	}
	assertStringList(t, body["response_types_supported"], []string{"code"})
	if _, ok := body["grant_types_supported"]; ok {
		t.Fatal("grant types appeared before the token endpoint was registered")
	}

	if err := h.Register(fakeTokenEndpoint([]string{"authorization_code", "refresh_token"}, []string{"none", "client_secret_basic"}, nil)); err != nil {
		t.Fatal(err)
	}
	if err := h.Register(Endpoint{Kind: Registration, Path: "/register", Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})}); err != nil {
		t.Fatal(err)
	}
	if err := h.Register(Endpoint{Kind: Revocation, Path: "/revoke", Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})}); err != nil {
		t.Fatal(err)
	}
	if err := h.Register(Endpoint{Kind: Userinfo, Path: "/userinfo", Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})}); err != nil {
		t.Fatal(err)
	}
	if err := h.Register(Endpoint{Kind: EndSession, Path: "/logout", Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})}); err != nil {
		t.Fatal(err)
	}
	discovery := fetchJSON(t, h, discoveryPath)
	metadata := fetchJSON(t, h, metadataPath)
	if !reflect.DeepEqual(discovery, metadata) {
		t.Fatalf("metadata = %v, discovery = %v", metadata, discovery)
	}
	if discovery["token_endpoint"] != testIssuer+"/token" {
		t.Fatalf("token_endpoint = %v", discovery["token_endpoint"])
	}
	if discovery["registration_endpoint"] != testIssuer+"/register" {
		t.Fatalf("registration_endpoint = %v", discovery["registration_endpoint"])
	}
	if discovery["revocation_endpoint"] != testIssuer+"/revoke" {
		t.Fatalf("revocation_endpoint = %v", discovery["revocation_endpoint"])
	}
	if discovery["userinfo_endpoint"] != testIssuer+"/userinfo" {
		t.Fatalf("userinfo_endpoint = %v", discovery["userinfo_endpoint"])
	}
	if discovery["end_session_endpoint"] != testIssuer+"/logout" {
		t.Fatalf("end_session_endpoint = %v", discovery["end_session_endpoint"])
	}
	assertStringList(t, discovery["grant_types_supported"], []string{"authorization_code", "refresh_token"})
	assertStringList(t, discovery["token_endpoint_auth_methods_supported"], []string{"none", "client_secret_basic"})
}

func TestPathIssuerRegisteredEndpointUsesConfiguredIssuer(t *testing.T) {
	issuer := "https://auth.example.com/tenant1"
	h := New(Options{Issuer: issuer, Keys: staticKeys{}})
	if err := h.Register(Endpoint{
		Kind:          Authorization,
		Path:          "/authorize",
		Handler:       http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}),
		ResponseTypes: []string{"code"},
	}); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, metadataPath+"/tenant1", nil)
	req.Host = "evil.example.com"
	req.Header.Set("X-Forwarded-Host", "evil.example.com")
	h.ServeHTTP(rec, req)
	body := decodeJSON(t, rec)
	if body["authorization_endpoint"] != issuer+"/authorize" {
		t.Fatalf("authorization_endpoint = %v", body["authorization_endpoint"])
	}
}

func TestMetadataIssuerEqualsConfiguredIssuer(t *testing.T) {
	h := New(Options{Issuer: testIssuer, Keys: staticKeys{}})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, metadataPath, nil)
	req.Host = "evil.example.com"
	req.Header.Set("X-Forwarded-Host", "evil.example.com")
	req.Header.Set("Forwarded", "host=evil.example.com")
	h.ServeHTTP(rec, req)
	body := decodeJSON(t, rec)
	if body["issuer"] != testIssuer {
		t.Fatalf("issuer = %v", body["issuer"])
	}
	if body["jwks_uri"] != testIssuer+"/jwks" {
		t.Fatalf("jwks_uri = %v", body["jwks_uri"])
	}
	for _, missing := range []string{"authorization_endpoint", "token_endpoint", "userinfo_endpoint", "revocation_endpoint", "registration_endpoint", "end_session_endpoint"} {
		if _, ok := body[missing]; ok {
			t.Fatalf("metadata listed %s", missing)
		}
	}
}

func TestCORSAllowsConfiguredOriginOnMetadataAndJWKS(t *testing.T) {
	h := New(Options{Issuer: testIssuer, Keys: staticKeys{}, CORSOrigins: []string{testCORSOrigin}})
	for _, path := range []string{metadataPath, jwksPath} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Origin", testCORSOrigin)
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s status = %d", path, rec.Code)
		}
		if got := rec.Header().Get(corsAllowOrigin); got != testCORSOrigin {
			t.Fatalf("%s Access-Control-Allow-Origin = %q", path, got)
		}
		if got := rec.Header().Get("Vary"); got != "Origin" {
			t.Fatalf("%s Vary = %q", path, got)
		}
	}
}

func TestCORSOmitsHeaderForOtherOrMissingOrigins(t *testing.T) {
	configured := New(Options{Issuer: testIssuer, Keys: staticKeys{}, CORSOrigins: []string{testCORSOrigin}})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, metadataPath, nil)
	req.Header.Set("Origin", testEvilOrigin)
	configured.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if got := rec.Header().Get(corsAllowOrigin); got != "" {
		t.Fatalf("unexpected CORS header %q for other origin", got)
	}
	if got := rec.Header().Get("Vary"); got != "Origin" {
		t.Fatalf("denied origin Vary = %q, want Origin", got)
	}

	noOrigin := httptest.NewRecorder()
	configured.ServeHTTP(noOrigin, httptest.NewRequest(http.MethodGet, metadataPath, nil))
	if noOrigin.Code != http.StatusOK {
		t.Fatalf("metadata without Origin status = %d", noOrigin.Code)
	}
	if got := noOrigin.Header().Get("Vary"); got != "Origin" {
		t.Fatalf("metadata without Origin Vary = %q, want Origin", got)
	}
	jwksNoOrigin := httptest.NewRecorder()
	configured.ServeHTTP(jwksNoOrigin, httptest.NewRequest(http.MethodGet, jwksPath, nil))
	if jwksNoOrigin.Code != http.StatusOK {
		t.Fatalf("jwks without Origin status = %d", jwksNoOrigin.Code)
	}
	if got := jwksNoOrigin.Header().Get("Vary"); got != "Origin" {
		t.Fatalf("jwks without Origin Vary = %q, want Origin", got)
	}

	none := New(Options{Issuer: testIssuer, Keys: staticKeys{}})
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, jwksPath, nil)
	req.Header.Set("Origin", testCORSOrigin)
	none.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("jwks status = %d", rec.Code)
	}
	if got := rec.Header().Get(corsAllowOrigin); got != "" {
		t.Fatalf("unexpected CORS header %q when no origin is configured", got)
	}
	if got := rec.Header().Get("Vary"); got != "Origin" {
		t.Fatalf("unconfigured origin Vary = %q, want Origin", got)
	}
}

func TestCORSOmitsHeaderOnOtherEndpoints(t *testing.T) {
	h := New(Options{Issuer: testIssuer, Keys: staticKeys{}, CORSOrigins: []string{testCORSOrigin}})

	token := httptest.NewRecorder()
	tokenReq := httptest.NewRequest(http.MethodPost, "/token", nil)
	tokenReq.Header.Set("Origin", testCORSOrigin)
	h.ServeHTTP(token, tokenReq)
	if got := token.Header().Get(corsAllowOrigin); got != "" {
		t.Fatalf("POST /token sent CORS header %q", got)
	}

	discovery := httptest.NewRecorder()
	discReq := httptest.NewRequest(http.MethodGet, discoveryPath, nil)
	discReq.Header.Set("Origin", testCORSOrigin)
	h.ServeHTTP(discovery, discReq)
	if discovery.Code != http.StatusOK {
		t.Fatalf("discovery status = %d", discovery.Code)
	}
	if got := discovery.Header().Get(corsAllowOrigin); got != "" {
		t.Fatalf("discovery sent CORS header %q", got)
	}
}

func TestMetadataUnsupportedMethods(t *testing.T) {
	h := New(Options{Issuer: testIssuer, Keys: staticKeys{}})
	for _, method := range []string{http.MethodPost, http.MethodHead, http.MethodPut} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, metadataPath, nil))
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s %s status = %d, want 405", method, metadataPath, rec.Code)
		}
	}
}

func TestPathIssuerMetadataCORSAndPrefixedJWKS(t *testing.T) {
	issuer := "https://auth.example.com/tenant1"
	h := New(Options{Issuer: issuer, Keys: staticKeys{}, CORSOrigins: []string{testCORSOrigin}})

	inserted := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, metadataPath+"/tenant1", nil)
	req.Header.Set("Origin", testCORSOrigin)
	h.ServeHTTP(inserted, req)
	if inserted.Code != http.StatusOK {
		t.Fatalf("insertion status = %d", inserted.Code)
	}
	if got := inserted.Header().Get(corsAllowOrigin); got != testCORSOrigin {
		t.Fatalf("insertion CORS = %q", got)
	}

	jwks := httptest.NewRecorder()
	jwksReq := httptest.NewRequest(http.MethodGet, "/tenant1"+jwksPath, nil)
	jwksReq.Header.Set("Origin", testCORSOrigin)
	h.ServeHTTP(jwks, jwksReq)
	if jwks.Code != http.StatusOK {
		t.Fatalf("prefixed jwks status = %d", jwks.Code)
	}
	if got := jwks.Header().Get(corsAllowOrigin); got != testCORSOrigin {
		t.Fatalf("prefixed jwks CORS = %q", got)
	}
}

func TestNormalizeCORSOrigin(t *testing.T) {
	got, ok := NormalizeCORSOrigin("https://app.example.com/")
	if !ok || got != testCORSOrigin {
		t.Fatalf("normalized = %q ok=%v", got, ok)
	}
	for _, value := range []string{"*", "https://app.example.com/path", "http://app.example.com", "https://user:pass@app.example.com", "not-an-origin"} {
		if _, ok := NormalizeCORSOrigin(value); ok {
			t.Fatalf("accepted invalid origin %q", value)
		}
	}
	if _, ok := NormalizeCORSOrigin("http://127.0.0.1:3000"); !ok {
		t.Fatal("loopback http origin was refused")
	}
}

func fakeTokenEndpoint(grants, methods []string, handler http.Handler) Endpoint {
	if handler == nil {
		handler = http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	}
	return Endpoint{
		Kind:        Token,
		Path:        "/token",
		Handler:     handler,
		GrantTypes:  grants,
		AuthMethods: methods,
	}
}

func fetchJSON(t *testing.T, h *Handler, path string) map[string]any {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("%s status = %d", path, rec.Code)
	}
	return decodeJSON(t, rec)
}

func decodeJSON(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	return body
}
