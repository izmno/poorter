package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCONN01MissingIssuerNamesKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "poorter.yaml")
	content := "issuer: https://auth.example.com\nconnectors:\n  - name: corp\n    type: oidc\n    client_id: poorter\n    client_secret_env: POORTER_CONNECTOR_CORP_SECRET\n    scopes:\n      - openid\nkeys:\n  master_key_env: POORTER_MASTER_KEY\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := LoadConfig(path, func(name string) (string, bool) {
		switch name {
		case "POORTER_MASTER_KEY":
			return "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", true
		case "POORTER_CONNECTOR_CORP_SECRET":
			return "connector-secret", true
		default:
			return "", false
		}
	})
	if err == nil {
		t.Fatal("connector without issuer was accepted")
	}
	if !strings.Contains(err.Error(), "issuer") {
		t.Fatalf("error = %v, want issuer", err)
	}
}

func TestCONN01UnknownTypeNamesKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "poorter.yaml")
	content := "issuer: https://auth.example.com\nconnectors:\n  - name: corp\n    type: saml\n    issuer: https://idp.example.com\n    client_id: poorter\n    client_secret_env: POORTER_CONNECTOR_CORP_SECRET\n    scopes:\n      - openid\nkeys:\n  master_key_env: POORTER_MASTER_KEY\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	got := runBin(t, []string{
		"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"POORTER_CONNECTOR_CORP_SECRET=connector-secret",
	}, "check-config", "--config", path)
	if got.code == 0 {
		t.Fatal("unknown connector type was accepted")
	}
	if !strings.Contains(got.stderr, "type") {
		t.Fatalf("stderr = %q, want type", got.stderr)
	}
}

func TestCONN01MissingRequiredConnectorValues(t *testing.T) {
	cases := []struct {
		name string
		yaml string
		key  string
	}{
		{name: "name", key: "name", yaml: "issuer: https://auth.example.com\nconnectors:\n  - type: oidc\n    issuer: https://idp.example.com\n    client_id: poorter\n    client_secret_env: POORTER_CONNECTOR_CORP_SECRET\n    scopes: [openid]\nkeys:\n  master_key_env: POORTER_MASTER_KEY\n"},
		{name: "client_id", key: "client_id", yaml: "issuer: https://auth.example.com\nconnectors:\n  - name: corp\n    type: oidc\n    issuer: https://idp.example.com\n    client_secret_env: POORTER_CONNECTOR_CORP_SECRET\n    scopes: [openid]\nkeys:\n  master_key_env: POORTER_MASTER_KEY\n"},
		{name: "secret", key: "client_secret_env", yaml: "issuer: https://auth.example.com\nconnectors:\n  - name: corp\n    type: oidc\n    issuer: https://idp.example.com\n    client_id: poorter\n    scopes: [openid]\nkeys:\n  master_key_env: POORTER_MASTER_KEY\n"},
		{name: "scopes", key: "scopes", yaml: "issuer: https://auth.example.com\nconnectors:\n  - name: corp\n    type: oidc\n    issuer: https://idp.example.com\n    client_id: poorter\n    client_secret_env: POORTER_CONNECTOR_CORP_SECRET\nkeys:\n  master_key_env: POORTER_MASTER_KEY\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeFile(t, "connector.yaml", tc.yaml)
			got := runBin(t, []string{
				"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
				"POORTER_CONNECTOR_CORP_SECRET=connector-secret",
			}, "check-config", "--config", path)
			if got.code == 0 {
				t.Fatal("expected non-zero exit")
			}
			if !strings.Contains(got.stderr, tc.key) {
				t.Fatalf("stderr = %q, want %s", got.stderr, tc.key)
			}
			if strings.Contains(got.stdout+got.stderr, "connector-secret") {
				t.Fatal("output contained the connector secret")
			}
		})
	}
}
