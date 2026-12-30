package clients

import (
	"strings"
	"testing"
)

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
