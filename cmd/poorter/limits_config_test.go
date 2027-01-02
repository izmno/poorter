package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/izmno/poorter/internal/limit"
)

func TestLIM03LoadConfigDefaults(t *testing.T) {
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
	if cfg.Limits.Body.Token != limit.DefaultBody || cfg.Limits.Body.Authorize != limit.DefaultBody {
		t.Fatalf("body defaults = %+v", cfg.Limits.Body)
	}
	if cfg.Limits.Rate.Authorize != limit.DefaultAuthorizeRate || cfg.Limits.Rate.Callback != limit.DefaultCallbackRate {
		t.Fatalf("rate defaults = %+v", cfg.Limits.Rate)
	}
	if cfg.Limits.Rate.Token != limit.DefaultTokenRate || cfg.Limits.Rate.Revoke != limit.DefaultRevokeRate || cfg.Limits.Rate.Consent != limit.DefaultConsentRate {
		t.Fatalf("rate defaults = %+v", cfg.Limits.Rate)
	}
}

func TestLIM04LoadConfigCustomLimits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "poorter.yaml")
	content := "issuer: https://auth.example.com\nlimits:\n  rate:\n    token: 5\n  body:\n    token: 32\nkeys:\n  master_key_env: POORTER_TEST_SECRET\n"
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
	if cfg.Limits.Rate.Token != 5 {
		t.Fatalf("token rate = %d", cfg.Limits.Rate.Token)
	}
	if cfg.Limits.Body.Token != 32 {
		t.Fatalf("token body = %d", cfg.Limits.Body.Token)
	}
}

func TestLegacyTokenRateLimitAppliesToRevoke(t *testing.T) {
	path := filepath.Join(t.TempDir(), "poorter.yaml")
	content := "issuer: https://auth.example.com\ntoken_rate_limit: 5\nkeys:\n  master_key_env: POORTER_TEST_SECRET\n"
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
	if cfg.Limits.Rate.Token != 5 {
		t.Fatalf("token rate = %d", cfg.Limits.Rate.Token)
	}
	if cfg.Limits.Rate.Revoke != 5 {
		t.Fatalf("revoke rate = %d, want legacy token_rate_limit", cfg.Limits.Rate.Revoke)
	}
}

func TestLegacyTokenRateLimitDoesNotOverrideRevokeSetting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "poorter.yaml")
	content := "issuer: https://auth.example.com\ntoken_rate_limit: 5\nlimits:\n  rate:\n    revoke: 7\nkeys:\n  master_key_env: POORTER_TEST_SECRET\n"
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
	if cfg.Limits.Rate.Revoke != 7 {
		t.Fatalf("revoke rate = %d", cfg.Limits.Rate.Revoke)
	}
}

func TestRateLimitCapRejected(t *testing.T) {
	path := writeFile(t, "poorter.yaml", "issuer: https://auth.example.com\nlimits:\n  rate:\n    authorize: 10001\nkeys:\n  master_key_env: POORTER_MASTER_KEY\n")
	got := runBin(t, []string{"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}, "check-config", "--config", path)
	if got.code == 0 {
		t.Fatal("rate limit above 10000 was accepted")
	}
	if !strings.Contains(got.stderr, "limits.rate.authorize") {
		t.Fatalf("stderr = %q", got.stderr)
	}
}

func TestLIM09CheckConfigRejectsZeroTokenRate(t *testing.T) {
	path := writeFile(t, "poorter.yaml", "issuer: https://auth.example.com\nlimits:\n  rate:\n    token: 0\nkeys:\n  master_key_env: POORTER_MASTER_KEY\n")
	got := runBin(t, []string{"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}, "check-config", "--config", path)
	if got.code == 0 {
		t.Fatal("zero token rate was accepted")
	}
	if !strings.Contains(got.stderr, "limits.rate.token") {
		t.Fatalf("stderr = %q", got.stderr)
	}
}

func TestLIM09CheckConfigRejectsNegativeAndNonNumericLimits(t *testing.T) {
	neg := writeFile(t, "neg.yaml", "issuer: https://auth.example.com\nlimits:\n  body:\n    token: -1\nkeys:\n  master_key_env: POORTER_MASTER_KEY\n")
	got := runBin(t, []string{"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}, "check-config", "--config", neg)
	if got.code == 0 {
		t.Fatal("negative body limit was accepted")
	}
	if !strings.Contains(got.stderr, "limits.body.token") {
		t.Fatalf("stderr = %q", got.stderr)
	}
	text := writeFile(t, "text.yaml", "issuer: https://auth.example.com\nlimits:\n  rate:\n    token: many\nkeys:\n  master_key_env: POORTER_MASTER_KEY\n")
	got = runBin(t, []string{"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}, "check-config", "--config", text)
	if got.code == 0 {
		t.Fatal("non-numeric rate limit was accepted")
	}
	if !strings.Contains(got.stderr, "limits.rate.token") {
		t.Fatalf("stderr = %q", got.stderr)
	}
}
