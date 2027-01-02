package clients

import (
	"strings"
	"testing"
)

func TestPostLogoutRedirectURIExactMatch(t *testing.T) {
	c := Client{
		ID:                     "web-app",
		RedirectURIs:           []string{"https://app.example.com/callback"},
		PostLogoutRedirectURIs: []string{"https://app.example.com/signed-out"},
	}
	if !c.AllowsPostLogoutRedirectURI("https://app.example.com/signed-out") {
		t.Fatal("registered post-logout URI was refused")
	}
	if c.AllowsPostLogoutRedirectURI("https://app.example.com/signed-out/") {
		t.Fatal("trailing slash matched a registered post-logout URI")
	}
	if c.AllowsPostLogoutRedirectURI("https://evil.example.com/") {
		t.Fatal("unregistered post-logout URI was accepted")
	}
}

func TestLookupByClientIDExact(t *testing.T) {
	reg, err := NewRegistry([]Client{{
		ID:           "web-app",
		RedirectURIs: []string{"https://app.example.com/callback"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	got, ok := reg.Lookup("web-app")
	if !ok {
		t.Fatal("web-app was not found")
	}
	if got.ID != "web-app" {
		t.Fatalf("Lookup ID = %q, want web-app", got.ID)
	}
	if _, ok := reg.Lookup("Web-App"); ok {
		t.Fatal("Web-App matched web-app")
	}
}

func TestStaticClientDefaultGrantTypes(t *testing.T) {
	reg, err := NewRegistry([]Client{{
		ID:           "web-app",
		RedirectURIs: []string{"https://app.example.com/callback"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	got, ok := reg.Lookup("web-app")
	if !ok {
		t.Fatal("web-app was not found")
	}
	if !got.AllowsGrant("authorization_code") || !got.AllowsGrant("refresh_token") {
		t.Fatalf("static grant types = %v", got.GrantTypes)
	}
}

func TestStaticClientPreApproved(t *testing.T) {
	reg, err := NewRegistry([]Client{{
		ID:           "web-app",
		RedirectURIs: []string{"https://app.example.com/callback"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	got, ok := reg.Lookup("web-app")
	if !ok {
		t.Fatal("web-app was not found")
	}
	if !got.PreApproved {
		t.Fatal("static client was not reported as pre-approved")
	}
}

func TestDuplicateClientIDRefused(t *testing.T) {
	_, err := NewRegistry([]Client{
		{ID: "web-app", RedirectURIs: []string{"https://app.example.com/callback"}},
		{ID: "web-app", RedirectURIs: []string{"https://app.example.com/other"}},
	})
	if err == nil {
		t.Fatal("duplicate client_id was accepted")
	}
	if !strings.Contains(err.Error(), "web-app") {
		t.Fatalf("error = %v, want duplicated client_id", err)
	}
}

func TestClientWithoutRedirectURIRefused(t *testing.T) {
	err := ValidateStatic([]Client{{ID: "web-app", RedirectURIs: []string{}}})
	if err == nil {
		t.Fatal("client with no redirect URI was accepted")
	}
	if !strings.Contains(err.Error(), "web-app") {
		t.Fatalf("error = %v, want client name", err)
	}
}

func TestRedirectURIMustBeHTTPSOrLoopbackHTTP(t *testing.T) {
	if err := ValidateRedirectURI("https://app.example.com/callback"); err != nil {
		t.Fatalf("https redirect URI was refused: %v", err)
	}
	if err := ValidateRedirectURI("http://127.0.0.1:8080/callback"); err != nil {
		t.Fatalf("loopback http redirect URI was refused: %v", err)
	}
	if err := ValidateRedirectURI("http://localhost/callback"); err != nil {
		t.Fatalf("localhost http redirect URI was refused: %v", err)
	}
	if err := ValidateRedirectURI("http://[::1]/callback"); err != nil {
		t.Fatalf("IPv6 loopback http redirect URI was refused: %v", err)
	}
	if err := ValidateRedirectURI("http://app.example.com/callback"); err == nil {
		t.Fatal("non-loopback http redirect URI was accepted")
	}
}

func TestRedirectURIFragmentRefused(t *testing.T) {
	if err := ValidateRedirectURI("https://app.example.com/callback#x"); err == nil {
		t.Fatal("redirect URI with a fragment was accepted")
	}
}

func TestRedirectURIHostMustMatchCIMDHostRules(t *testing.T) {
	if err := ValidateRedirectURI("https://xn--exmple-cua.com/cb"); err != nil {
		t.Fatalf("punycode redirect URI was refused: %v", err)
	}
	refused := []string{
		"https://exämple.com/cb",
		"https://app.example.com./cb",
		"https://user:pass@app.example.com/cb",
	}
	for _, uri := range refused {
		if err := ValidateRedirectURI(uri); err == nil {
			t.Fatalf("redirect URI %q was accepted", uri)
		}
	}
}

func TestValidateStaticRefusesUnicodeAndTrailingDotRedirect(t *testing.T) {
	for _, uri := range []string{"https://exämple.com/cb", "https://app.example.com./cb"} {
		err := ValidateStatic([]Client{{
			ID:           "web-app",
			RedirectURIs: []string{uri},
		}})
		if err == nil {
			t.Fatalf("static client redirect URI %q was accepted", uri)
		}
	}
}

func TestConfidentialClientRequiresSecretReference(t *testing.T) {
	err := ValidateStatic([]Client{{
		ID:           "api",
		RedirectURIs: []string{"https://api.example.com/callback"},
		Confidential: true,
	}})
	if err == nil {
		t.Fatal("confidential client without a secret reference was accepted")
	}
	if !strings.Contains(err.Error(), "api") {
		t.Fatalf("error = %v, want client name", err)
	}
	if strings.Contains(err.Error(), "s3cr3t") {
		t.Fatal("error contained a secret")
	}
}

func TestConfidentialClientRequiresResolvedSecret(t *testing.T) {
	err := CheckConfidentialSecrets([]Client{{
		ID:           "api",
		RedirectURIs: []string{"https://api.example.com/callback"},
		Confidential: true,
		SecretEnv:    "API_SECRET",
	}})
	if err == nil {
		t.Fatal("confidential client with an empty secret was accepted")
	}
	if !strings.Contains(err.Error(), "api") {
		t.Fatalf("error = %v, want client name", err)
	}
}

func TestRedirectURIExactMatch(t *testing.T) {
	c := Client{
		ID:           "web-app",
		RedirectURIs: []string{"https://app.example.com/callback"},
	}
	if !c.AllowsRedirectURI("https://app.example.com/callback") {
		t.Fatal("exact redirect URI was refused")
	}
	if c.AllowsRedirectURI("https://app.example.com/callback/") {
		t.Fatal("trailing slash was accepted")
	}
	if c.AllowsRedirectURI("https://evil.example.com/callback") {
		t.Fatal("different host was accepted")
	}
}

func TestLoopbackHTTPPortIgnored(t *testing.T) {
	c := Client{
		ID:           "native",
		RedirectURIs: []string{"http://127.0.0.1/callback"},
	}
	if !c.AllowsRedirectURI("http://127.0.0.1:53124/callback") {
		t.Fatal("loopback redirect URI with a different port was refused")
	}
	if c.AllowsRedirectURI("http://localhost:53124/callback") {
		t.Fatal("different loopback host was accepted")
	}
}

func TestHTTPSLoopbackPortIsNotIgnored(t *testing.T) {
	c := Client{
		ID:           "web-app",
		RedirectURIs: []string{"https://127.0.0.1/callback"},
	}
	if c.AllowsRedirectURI("https://127.0.0.1:8443/callback") {
		t.Fatal("https loopback port difference was accepted")
	}
}

func TestInvalidRedirectURIErrorOmitsUserinfo(t *testing.T) {
	err := ValidateStatic([]Client{{
		ID:           "web-app",
		RedirectURIs: []string{"https://user:pass@app.example.com/callback"},
	}})
	if err == nil {
		t.Fatal("redirect URI with userinfo was accepted")
	}
	if !strings.Contains(err.Error(), "web-app") {
		t.Fatalf("error = %v, want client name", err)
	}
	if !strings.Contains(err.Error(), "userinfo") {
		t.Fatalf("error = %v, want userinfo reason", err)
	}
	if strings.Contains(err.Error(), "pass") || strings.Contains(err.Error(), "user:pass") {
		t.Fatal("error contained redirect URI userinfo")
	}
}

func TestStaticClientIDHTTPSReserved(t *testing.T) {
	ids := []string{
		"https://client.example.com/metadata.json",
		"HTTPS://client.example.com/metadata.json",
		"Https://client.example.com/metadata.json",
		" https://client.example.com/metadata.json",
	}
	for _, id := range ids {
		err := ValidateStatic([]Client{{
			ID:           id,
			RedirectURIs: []string{"https://app.example.com/callback"},
		}})
		if err == nil {
			t.Fatalf("client_id %q was accepted", id)
		}
	}
}

func TestStaticClientIDWhitespaceRefused(t *testing.T) {
	for _, id := range []string{" web-app", "web-app ", " web-app "} {
		err := ValidateStatic([]Client{{
			ID:           id,
			RedirectURIs: []string{"https://app.example.com/callback"},
		}})
		if err == nil {
			t.Fatalf("client_id %q with surrounding whitespace was accepted", id)
		}
	}
}

func TestNewRegistryRefusesConfidentialClientWithoutSecret(t *testing.T) {
	_, err := NewRegistry([]Client{{
		ID:           "api",
		RedirectURIs: []string{"https://api.example.com/callback"},
		Confidential: true,
		SecretEnv:    "API_SECRET",
	}})
	if err == nil {
		t.Fatal("confidential client with an empty secret was registered")
	}
	if !strings.Contains(err.Error(), "api") {
		t.Fatalf("error = %v, want client name", err)
	}
}

func TestRedirectURIDotPathSegmentsRefused(t *testing.T) {
	registered := []string{
		"https://app.example.com/./callback",
		"https://app.example.com/callback/../evil",
		"https://app.example.com/%2e%2e/callback",
	}
	for _, uri := range registered {
		if err := ValidateRedirectURI(uri); err == nil {
			t.Fatalf("registered redirect URI %q was accepted", uri)
		}
	}
	if MatchRedirectURI("https://app.example.com/callback", "https://app.example.com/callback/../evil") {
		t.Fatal("requested redirect URI with a .. path segment matched")
	}
	if MatchRedirectURI("https://app.example.com/./callback", "https://app.example.com/./callback") {
		t.Fatal("redirect URIs with a . path segment matched")
	}
}

func TestMatchRedirectURIRequiresValidURIs(t *testing.T) {
	if MatchRedirectURI("not-a-uri", "not-a-uri") {
		t.Fatal("invalid redirect URIs matched")
	}
	if MatchRedirectURI("https://app.example.com/callback#x", "https://app.example.com/callback#x") {
		t.Fatal("redirect URIs with fragments matched")
	}
}

func TestEmptyRedirectPortRefused(t *testing.T) {
	if err := ValidateRedirectURI("http://127.0.0.1:/callback"); err == nil {
		t.Fatal("redirect URI with an empty port was accepted")
	}
	if err := ValidateRedirectURI("http://[::1]:/callback"); err == nil {
		t.Fatal("IPv6 redirect URI with an empty port was accepted")
	}
}

func TestLoopbackRedirectMatchingExactExceptPort(t *testing.T) {
	c := Client{
		ID:           "native",
		RedirectURIs: []string{"http://[::1]/callback"},
	}
	if !c.AllowsRedirectURI("http://[::1]:53124/callback") {
		t.Fatal("bracketed IPv6 loopback URI with a different port was refused")
	}
	if c.AllowsRedirectURI("http://::1/callback") {
		t.Fatal("unbracketed IPv6 loopback URI was accepted")
	}
	if c.AllowsRedirectURI("http://[::1]:53124/other") {
		t.Fatal("loopback URI with a different path was accepted")
	}

	withQuery := Client{
		ID:           "native",
		RedirectURIs: []string{"http://127.0.0.1/callback?x=a@b"},
	}
	if !withQuery.AllowsRedirectURI("http://127.0.0.1:53124/callback?x=a@b") {
		t.Fatal("loopback URI with @ in the query was refused")
	}
	if withQuery.AllowsRedirectURI("http://127.0.0.1:53124/callback?x=other") {
		t.Fatal("loopback URI with a different query was accepted")
	}

	if err := ValidateRedirectURI("http://127.0.0.1:99999/callback"); err == nil {
		t.Fatal("out-of-range port was accepted")
	}
	if MatchRedirectURI("http://127.0.0.1/callback", "http://127.0.0.1:99999/callback") {
		t.Fatal("out-of-range port matched")
	}
	if MatchRedirectURI("http://127.0.0.1/callback", "http://127.0.0.1:abc/callback") {
		t.Fatal("non-numeric port matched")
	}
}

func TestSecretEqualConstantTime(t *testing.T) {
	if !SecretEqual("s3cr3t-value", "s3cr3t-value") {
		t.Fatal("matching secrets were refused")
	}
	if SecretEqual("s3cr3t-value", "other-value") {
		t.Fatal("different secrets were accepted")
	}
	if SecretEqual("", "") {
		t.Fatal("empty secrets were accepted")
	}
	c := Client{Confidential: true, Secret: "s3cr3t-value"}
	if !c.CheckSecret("s3cr3t-value") {
		t.Fatal("confidential client rejected its secret")
	}
	if c.CheckSecret("wrong-secret") {
		t.Fatal("confidential client accepted a wrong secret")
	}
	public := Client{Confidential: false, Secret: "s3cr3t-value"}
	if public.CheckSecret("s3cr3t-value") {
		t.Fatal("public client authenticated with a secret")
	}
}
