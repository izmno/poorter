package main

import (
	"bytes"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestCheckConfigAcceptsPostLogoutRedirectURIs(t *testing.T) {
	path := writeFile(t, "logout.yaml", clientsConfigYAML(`
  - client_id: web-app
    redirect_uris: ["https://app.example.com/callback"]
    post_logout_redirect_uris: ["https://app.example.com/signed-out"]
`))
	got := runBin(t, []string{"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}, "check-config", "--config", path)
	if got.code != 0 {
		t.Fatalf("exit %d, stderr %q", got.code, got.stderr)
	}
}

func TestCheckConfigRefusesInvalidPostLogoutRedirectURI(t *testing.T) {
	path := writeFile(t, "bad-logout.yaml", clientsConfigYAML(`
  - client_id: web-app
    redirect_uris: ["https://app.example.com/callback"]
    post_logout_redirect_uris: ["https://evil.example.com/signed-out#x"]
`))
	got := runBin(t, []string{"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}, "check-config", "--config", path)
	if got.code == 0 {
		t.Fatal("expected non-zero exit")
	}
}

func TestCheckConfigAcceptsStaticClients(t *testing.T) {
	path := writeFile(t, "clients.yaml", clientsConfigYAML(`
  - client_id: web-app
    redirect_uris: ["https://app.example.com/callback"]
`))
	got := runBin(t, []string{"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}, "check-config", "--config", path)
	if got.code != 0 {
		t.Fatalf("exit %d, stderr %q", got.code, got.stderr)
	}
	if strings.TrimSpace(got.stdout) != "config ok" {
		t.Fatalf("stdout = %q, want config ok", got.stdout)
	}
}

func TestCheckConfigAcceptsLoopbackHTTPRedirectURI(t *testing.T) {
	path := writeFile(t, "loopback.yaml", clientsConfigYAML(`
  - client_id: web-app
    redirect_uris: ["http://127.0.0.1:8080/callback"]
`))
	got := runBin(t, []string{"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}, "check-config", "--config", path)
	if got.code != 0 {
		t.Fatalf("exit %d, stderr %q", got.code, got.stderr)
	}
	if strings.TrimSpace(got.stdout) != "config ok" {
		t.Fatalf("stdout = %q, want config ok", got.stdout)
	}
}

func TestCheckConfigRefusesDuplicateClientID(t *testing.T) {
	path := writeFile(t, "dup.yaml", clientsConfigYAML(`
  - client_id: web-app
    redirect_uris: ["https://app.example.com/callback"]
  - client_id: web-app
    redirect_uris: ["https://app.example.com/other"]
`))
	got := runBin(t, []string{"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}, "check-config", "--config", path)
	if got.code == 0 {
		t.Fatal("expected non-zero exit")
	}
	if !strings.Contains(got.stderr, "web-app") {
		t.Fatalf("stderr = %q, want duplicated client_id", got.stderr)
	}
}

func TestCheckConfigRefusesUnicodeAndTrailingDotRedirectURI(t *testing.T) {
	for _, uri := range []string{"https://exämple.com/cb", "https://app.example.com./cb"} {
		path := writeFile(t, "bad-host.yaml", clientsConfigYAML(`
  - client_id: web-app
    redirect_uris: ["`+uri+`"]
`))
		got := runBin(t, []string{"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}, "check-config", "--config", path)
		if got.code == 0 {
			t.Fatalf("redirect URI %q was accepted", uri)
		}
	}
}

func TestCheckConfigRefusesNonLoopbackHTTPRedirectURI(t *testing.T) {
	path := writeFile(t, "http-redirect.yaml", clientsConfigYAML(`
  - client_id: web-app
    redirect_uris: ["http://app.example.com/callback"]
`))
	got := runBin(t, []string{"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}, "check-config", "--config", path)
	if got.code == 0 {
		t.Fatal("expected non-zero exit")
	}
	if !strings.Contains(got.stderr, "web-app") {
		t.Fatalf("stderr = %q, want client name", got.stderr)
	}
	if !strings.Contains(got.stderr, "http://app.example.com/callback") {
		t.Fatalf("stderr = %q, want redirect URI", got.stderr)
	}
}

func TestCheckConfigRedirectUserinfoPasswordNeverPrinted(t *testing.T) {
	path := writeFile(t, "userinfo.yaml", clientsConfigYAML(`
  - client_id: web-app
    redirect_uris: ["https://user:pass@app.example.com/callback"]
`))
	got := runBin(t, []string{"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}, "check-config", "--config", path)
	if got.code == 0 {
		t.Fatal("expected non-zero exit")
	}
	if !strings.Contains(got.stderr, "web-app") {
		t.Fatalf("stderr = %q, want client name", got.stderr)
	}
	if strings.Contains(got.stdout+got.stderr, "pass") || strings.Contains(got.stdout+got.stderr, "user:pass") {
		t.Fatal("output contained redirect URI userinfo")
	}
}

func TestCheckConfigRefusesDotPathRedirectURI(t *testing.T) {
	path := writeFile(t, "dot-path.yaml", clientsConfigYAML(`
  - client_id: web-app
    redirect_uris: ["https://app.example.com/callback/../evil"]
`))
	got := runBin(t, []string{"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}, "check-config", "--config", path)
	if got.code == 0 {
		t.Fatal("expected non-zero exit")
	}
	if !strings.Contains(got.stderr, "web-app") {
		t.Fatalf("stderr = %q, want client name", got.stderr)
	}
}

func TestCheckConfigRefusesRedirectURIFragment(t *testing.T) {
	path := writeFile(t, "fragment.yaml", clientsConfigYAML(`
  - client_id: web-app
    redirect_uris: ["https://app.example.com/callback#x"]
`))
	got := runBin(t, []string{"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}, "check-config", "--config", path)
	if got.code == 0 {
		t.Fatal("expected non-zero exit")
	}
	if !strings.Contains(got.stderr, "web-app") {
		t.Fatalf("stderr = %q, want client name", got.stderr)
	}
	if !strings.Contains(got.stderr, "https://app.example.com/callback#x") {
		t.Fatalf("stderr = %q, want redirect URI", got.stderr)
	}
}

func TestCheckConfigRefusesClientWithoutRedirectURI(t *testing.T) {
	path := writeFile(t, "no-redirect.yaml", clientsConfigYAML(`
  - client_id: web-app
    redirect_uris: []
`))
	got := runBin(t, []string{"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}, "check-config", "--config", path)
	if got.code == 0 {
		t.Fatal("expected non-zero exit")
	}
	if !strings.Contains(got.stderr, "web-app") {
		t.Fatalf("stderr = %q, want client name", got.stderr)
	}
}

func TestCheckConfigRefusesConfidentialClientWithoutSecret(t *testing.T) {
	path := writeFile(t, "confidential.yaml", clientsConfigYAML(`
  - client_id: api
    redirect_uris: ["https://api.example.com/callback"]
    confidential: true
    client_secret_env: API_SECRET
`))
	got := runBinUnset(t, []string{"API_SECRET"}, []string{"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}, "check-config", "--config", path)
	if got.code == 0 {
		t.Fatal("expected non-zero exit")
	}
	if !strings.Contains(got.stderr, "api") {
		t.Fatalf("stderr = %q, want client name", got.stderr)
	}
	if !strings.Contains(got.stderr, "clients[0].client_secret_env") {
		t.Fatalf("stderr = %q, want config key", got.stderr)
	}
	if !strings.Contains(got.stderr, "API_SECRET") {
		t.Fatalf("stderr = %q, want environment variable name", got.stderr)
	}
	if strings.Contains(got.stdout+got.stderr, "s3cr3t") {
		t.Fatal("output contained a secret")
	}

	empty := runBinUnset(t, []string{"API_SECRET"}, []string{"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "API_SECRET="}, "check-config", "--config", path)
	if empty.code == 0 {
		t.Fatal("expected non-zero exit for empty secret env")
	}
	if !strings.Contains(empty.stderr, "api") {
		t.Fatalf("stderr = %q, want client name", empty.stderr)
	}
	if !strings.Contains(empty.stderr, "clients[0].client_secret_env") {
		t.Fatalf("stderr = %q, want config key", empty.stderr)
	}
	if !strings.Contains(empty.stderr, "API_SECRET") {
		t.Fatalf("stderr = %q, want environment variable name", empty.stderr)
	}

	missingRef := writeFile(t, "confidential-no-ref.yaml", clientsConfigYAML(`
  - client_id: api
    redirect_uris: ["https://api.example.com/callback"]
    confidential: true
`))
	got = runBin(t, []string{"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}, "check-config", "--config", missingRef)
	if got.code == 0 {
		t.Fatal("expected non-zero exit for missing secret reference")
	}
	if !strings.Contains(got.stderr, "api") {
		t.Fatalf("stderr = %q, want client name", got.stderr)
	}
}

func TestCheckConfigAcceptsConfidentialClientWithSecret(t *testing.T) {
	path := writeFile(t, "confidential-ok.yaml", clientsConfigYAML(`
  - client_id: api
    redirect_uris: ["https://api.example.com/callback"]
    confidential: true
    client_secret_env: API_SECRET
`))
	got := runBin(t, []string{
		"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"API_SECRET=s3cr3t-value",
	}, "check-config", "--config", path)
	if got.code != 0 {
		t.Fatalf("exit %d, stderr %q", got.code, got.stderr)
	}
	if strings.Contains(got.stdout+got.stderr, "s3cr3t-value") {
		t.Fatal("output contained the secret")
	}
}

func TestLoadConfigConfidentialClientHoldsEnvSecret(t *testing.T) {
	path := writeFile(t, "confidential-load.yaml", clientsConfigYAML(`
  - client_id: api
    redirect_uris: ["https://api.example.com/callback"]
    confidential: true
    client_secret_env: API_SECRET
`))
	cfg, err := LoadConfig(path, func(name string) (string, bool) {
		switch name {
		case "POORTER_MASTER_KEY":
			return "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", true
		case "API_SECRET":
			return "s3cr3t-value", true
		default:
			return "", false
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	got, ok := cfg.Registry.Lookup("api")
	if !ok {
		t.Fatal("api was not found")
	}
	if !got.Confidential {
		t.Fatal("loaded client was not marked confidential")
	}
	if got.Secret != "s3cr3t-value" {
		t.Fatal("loaded secret did not match the environment value")
	}
	if !got.CheckSecret("s3cr3t-value") {
		t.Fatal("loaded confidential client rejected its secret")
	}
}

func TestCheckConfigRefusesHTTPSClientID(t *testing.T) {
	cases := []struct {
		name string
		id   string
	}{
		{name: "lower", id: "https://client.example.com/metadata.json"},
		{name: "upper", id: "HTTPS://client.example.com/metadata.json"},
		{name: "mixed", id: "Https://client.example.com/metadata.json"},
		{name: "leading-space", id: `" https://client.example.com/metadata.json"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeFile(t, "https-client-id.yaml", clientsConfigYAML(`
  - client_id: `+tc.id+`
    redirect_uris: ["https://app.example.com/callback"]
`))
			got := runBin(t, []string{"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}, "check-config", "--config", path)
			if got.code == 0 {
				t.Fatal("expected non-zero exit")
			}
		})
	}
}

func TestCheckConfigWithoutClientsSectionStillValid(t *testing.T) {
	path := writeFile(t, "no-clients.yaml", strings.TrimSpace(`
issuer: https://auth.example.com
keys:
  master_key_env: POORTER_MASTER_KEY
`)+"\n")
	got := runBin(t, []string{"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}, "check-config", "--config", path)
	if got.code != 0 {
		t.Fatalf("exit %d, stderr %q", got.code, got.stderr)
	}
	if strings.TrimSpace(got.stdout) != "config ok" {
		t.Fatalf("stdout = %q, want config ok", got.stdout)
	}
}

func TestLoadConfigStaticClientLookupAndPreApproved(t *testing.T) {
	path := writeFile(t, "lookup.yaml", clientsConfigYAML(`
  - client_id: web-app
    redirect_uris: ["https://app.example.com/callback"]
`))
	cfg, err := LoadConfig(path, func(name string) (string, bool) {
		if name == "POORTER_MASTER_KEY" {
			return "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", true
		}
		return "", false
	})
	if err != nil {
		t.Fatal(err)
	}
	got, ok := cfg.Registry.Lookup("web-app")
	if !ok {
		t.Fatal("web-app was not found")
	}
	if !got.PreApproved {
		t.Fatal("static client was not pre-approved")
	}
	if _, ok := cfg.Registry.Lookup("Web-App"); ok {
		t.Fatal("Web-App matched web-app")
	}
}

func TestConfidentialSecretErrorDoesNotPrintSecret(t *testing.T) {
	path := writeFile(t, "secret-error.yaml", clientsConfigYAML(`
  - client_id: api
    redirect_uris: ["https://api.example.com/callback"]
    confidential: true
    client_secret_env: API_SECRET
`)+"cleints: []\n")
	got := runBin(t, []string{
		"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"API_SECRET=s3cr3t-value",
	}, "check-config", "--config", path)
	if got.code == 0 {
		t.Fatal("expected non-zero exit")
	}
	if strings.Contains(got.stdout+got.stderr, "s3cr3t-value") {
		t.Fatal("combined output contained the secret")
	}
}

func TestLiteralClientSecretRefusedWithoutPrintingValue(t *testing.T) {
	path := writeFile(t, "literal-client-secret.yaml", clientsConfigYAML(`
  - client_id: api
    redirect_uris: ["https://api.example.com/callback"]
    confidential: true
    client_secret_env: SuperSecretValue
`))
	got := runBin(t, []string{"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}, "check-config", "--config", path)
	if got.code == 0 {
		t.Fatal("expected non-zero exit")
	}
	if strings.Contains(got.stdout+got.stderr, "SuperSecretValue") {
		t.Fatal("output contained the configured secret-reference value")
	}
}

func runBinUnset(t *testing.T, unset []string, env []string, args ...string) cmdResult {
	t.Helper()
	cmd := exec.Command(poorterBin, args...)
	base := os.Environ()
	for _, key := range unset {
		base = unsetEnv(base, key)
	}
	cmd.Env = append(base, env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else {
			t.Fatalf("run %v: %v", args, err)
		}
	}
	return cmdResult{stdout: stdout.String(), stderr: stderr.String(), code: code}
}

func clientsConfigYAML(clientsBlock string) string {
	return strings.TrimSpace(`
issuer: https://auth.example.com
clients:`+clientsBlock+`
keys:
  master_key_env: POORTER_MASTER_KEY
`) + "\n"
}
