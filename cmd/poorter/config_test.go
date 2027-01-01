package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadConfigReadsSecretFromEnvironment(t *testing.T) {
	path := filepath.Join(t.TempDir(), "poorter.yaml")
	content := "issuer: https://auth.example.com\nkeys:\n  master_key_env: POORTER_TEST_SECRET\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	lookup := func(name string) (string, bool) {
		if name == "POORTER_TEST_SECRET" {
			return "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", true
		}
		return "", false
	}
	cfg, err := LoadConfig(path, lookup)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Keys.MasterKey != "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" {
		t.Fatal("loaded secret did not match the environment value")
	}
}

func TestLoadConfigRejectsLiteralSecret(t *testing.T) {
	path := filepath.Join(t.TempDir(), "poorter.yaml")
	content := "issuer: https://auth.example.com\nkeys:\n  master_key_env: s3cr3t-value\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := LoadConfig(path, func(string) (string, bool) { return "unused", true })
	if err == nil {
		t.Fatal("literal secret was accepted")
	}
	if strings.Contains(err.Error(), "s3cr3t-value") {
		t.Fatal("error contained the secret value")
	}
}

func TestLoadConfigRejectsAlphanumericLiteralSecret(t *testing.T) {
	path := filepath.Join(t.TempDir(), "poorter.yaml")
	content := "issuer: https://auth.example.com\nkeys:\n  master_key_env: SuperSecretValue\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := LoadConfig(path, func(string) (string, bool) { return "", false })
	if err == nil {
		t.Fatal("alphanumeric literal secret was accepted")
	}
	if strings.Contains(err.Error(), "SuperSecretValue") {
		t.Fatal("error contained the configured secret-reference value")
	}
	if !strings.Contains(err.Error(), "master_key_env") {
		t.Fatalf("error = %v, want config key", err)
	}
	if !strings.Contains(err.Error(), "environment variable name") {
		t.Fatalf("error = %v, want environment variable name refusal", err)
	}
}

func TestValidEnvName(t *testing.T) {
	if !validEnvName("POORTER_MASTER_KEY") {
		t.Fatal("POORTER_MASTER_KEY should be a valid environment variable name")
	}
	if validEnvName("SuperSecretValue") {
		t.Fatal("SuperSecretValue should not be a valid environment variable name")
	}
	if validEnvName("POORTER_" + strings.Repeat("A", 64)) {
		t.Fatal("environment variable names longer than 64 characters should be refused")
	}
}

func TestLoadConfigEmptyFileHasNoKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "empty.yaml")
	if err := os.WriteFile(path, []byte(""), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := LoadConfig(path, os.LookupEnv)
	if err == nil {
		return
	}
	if !strings.Contains(err.Error(), "issuer") {
		t.Fatalf("empty file error = %v, want missing required key", err)
	}
}

func TestValidateHTTPSURLSharedHelper(t *testing.T) {
	valid := []string{
		"https://auth.example.com",
		"https://auth.example.com/poorter",
	}
	for _, value := range valid {
		if err := validateHTTPSURL("poorter.yaml", "issuer", value); err != nil {
			t.Errorf("valid issuer %q was refused: %v", value, err)
		}
	}
	invalid := []string{
		"http://auth.example.com",
		"not-a-url",
		"https://",
		"https://user:pass@auth.example.com",
		"https://auth.example.com?x=1",
		"https://auth.example.com#frag",
	}
	for _, value := range invalid {
		if err := validateHTTPSURL("poorter.yaml", "connectors[0].issuer", value); err == nil {
			t.Errorf("invalid issuer %q was accepted", value)
		}
	}
}

func TestLoadConfigDefaultAudienceAndTokenLifetime(t *testing.T) {
	path := filepath.Join(t.TempDir(), "poorter.yaml")
	content := "issuer: https://auth.example.com\nkeys:\n  master_key_env: POORTER_TEST_SECRET\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path, func(name string) (string, bool) {
		if name == "POORTER_TEST_SECRET" {
			return "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", true
		}
		return "", false
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Audience != "https://auth.example.com" {
		t.Fatalf("audience = %q", cfg.Audience)
	}
	if cfg.AccessTokenLifetime != 10*time.Minute {
		t.Fatalf("lifetime = %s", cfg.AccessTokenLifetime)
	}
	if cfg.RefreshIdleLifetime != 14*24*time.Hour {
		t.Fatalf("idle lifetime = %s", cfg.RefreshIdleLifetime)
	}
	if cfg.RefreshAbsoluteLifetime != 90*24*time.Hour {
		t.Fatalf("absolute lifetime = %s", cfg.RefreshAbsoluteLifetime)
	}
	if cfg.SessionIdleLifetime != 12*time.Hour {
		t.Fatalf("session idle lifetime = %s", cfg.SessionIdleLifetime)
	}
	if cfg.SessionAbsoluteLifetime != 7*24*time.Hour {
		t.Fatalf("session absolute lifetime = %s", cfg.SessionAbsoluteLifetime)
	}
}

func TestLoadConfigReadsRefreshTokenLifetimes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "poorter.yaml")
	content := "issuer: https://auth.example.com\nrefresh_token_idle_lifetime: 24h\nrefresh_token_absolute_lifetime: 48h\nkeys:\n  master_key_env: POORTER_TEST_SECRET\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path, func(name string) (string, bool) {
		if name == "POORTER_TEST_SECRET" {
			return "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", true
		}
		return "", false
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RefreshIdleLifetime != 24*time.Hour {
		t.Fatalf("idle lifetime = %s", cfg.RefreshIdleLifetime)
	}
	if cfg.RefreshAbsoluteLifetime != 48*time.Hour {
		t.Fatalf("absolute lifetime = %s", cfg.RefreshAbsoluteLifetime)
	}
}

func TestLoadConfigReadsSessionLifetimes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "poorter.yaml")
	content := "issuer: https://auth.example.com\nsession_idle_lifetime: 1h\nsession_absolute_lifetime: 24h\nkeys:\n  master_key_env: POORTER_TEST_SECRET\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path, func(name string) (string, bool) {
		if name == "POORTER_TEST_SECRET" {
			return "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", true
		}
		return "", false
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SessionIdleLifetime != time.Hour {
		t.Fatalf("session idle lifetime = %s", cfg.SessionIdleLifetime)
	}
	if cfg.SessionAbsoluteLifetime != 24*time.Hour {
		t.Fatalf("session absolute lifetime = %s", cfg.SessionAbsoluteLifetime)
	}
}

func TestLoadConfigRejectsSessionIdleLongerThanAbsolute(t *testing.T) {
	path := filepath.Join(t.TempDir(), "poorter.yaml")
	content := "issuer: https://auth.example.com\nsession_idle_lifetime: 48h\nsession_absolute_lifetime: 24h\nkeys:\n  master_key_env: POORTER_TEST_SECRET\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := LoadConfig(path, func(name string) (string, bool) {
		if name == "POORTER_TEST_SECRET" {
			return "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", true
		}
		return "", false
	})
	if err == nil {
		t.Fatal("session idle lifetime longer than absolute was accepted")
	}
}

func TestLoadConfigRejectsRefreshIdleLongerThanAbsolute(t *testing.T) {
	path := filepath.Join(t.TempDir(), "poorter.yaml")
	content := "issuer: https://auth.example.com\nrefresh_token_idle_lifetime: 48h\nrefresh_token_absolute_lifetime: 24h\nkeys:\n  master_key_env: POORTER_TEST_SECRET\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := LoadConfig(path, func(name string) (string, bool) {
		if name == "POORTER_TEST_SECRET" {
			return "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", true
		}
		return "", false
	})
	if err == nil {
		t.Fatal("idle lifetime longer than absolute was accepted")
	}
}

func TestLoadConfigReadsAudienceAndTokenLifetime(t *testing.T) {
	path := filepath.Join(t.TempDir(), "poorter.yaml")
	content := "issuer: https://auth.example.com\naudience: https://api.example.com\naccess_token_lifetime: 2m\nkeys:\n  master_key_env: POORTER_TEST_SECRET\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path, func(name string) (string, bool) {
		if name == "POORTER_TEST_SECRET" {
			return "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", true
		}
		return "", false
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Audience != "https://api.example.com" {
		t.Fatalf("audience = %q", cfg.Audience)
	}
	if cfg.AccessTokenLifetime != 2*time.Minute {
		t.Fatalf("lifetime = %s", cfg.AccessTokenLifetime)
	}
}

func TestLoadConfigRejectsAccessTokenLifetimeOutOfBounds(t *testing.T) {
	for _, lifetime := range []string{"30s", "11m", "90s500ms", "2h"} {
		path := filepath.Join(t.TempDir(), "poorter.yaml")
		content := "issuer: https://auth.example.com\naccess_token_lifetime: " + lifetime + "\nkeys:\n  master_key_env: POORTER_TEST_SECRET\n"
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := LoadConfig(path, func(name string) (string, bool) {
			if name == "POORTER_TEST_SECRET" {
				return "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", true
			}
			return "", false
		})
		if err == nil {
			t.Fatalf("lifetime %s was accepted", lifetime)
		}
	}
}

func TestLoadConfigRejectsZeroTokenRateLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "poorter.yaml")
	content := "issuer: https://auth.example.com\ntoken_rate_limit: 0\nkeys:\n  master_key_env: POORTER_TEST_SECRET\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := LoadConfig(path, func(name string) (string, bool) {
		if name == "POORTER_TEST_SECRET" {
			return "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", true
		}
		return "", false
	})
	if err == nil {
		t.Fatal("token_rate_limit 0 was accepted")
	}
}

func TestUnknownKeyErrorNamesFileAndKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(path, []byte("cleints: []\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := LoadConfig(path, os.LookupEnv)
	if err == nil {
		t.Fatal("unknown key was accepted")
	}
	if !strings.Contains(err.Error(), path+`: unknown key "cleints"`) {
		t.Fatalf("error = %v", err)
	}
}
