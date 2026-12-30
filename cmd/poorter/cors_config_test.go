package main

import (
	"strings"
	"testing"
)

func TestLoadConfigReadsCORSOrigins(t *testing.T) {
	path := writeFile(t, "cors.yaml", strings.TrimSpace(`
issuer: https://auth.example.com
cors:
  allowed_origins:
    - https://app.example.com
keys:
  master_key_env: POORTER_MASTER_KEY
`)+"\n")
	cfg, err := LoadConfig(path, func(name string) (string, bool) {
		if name == "POORTER_MASTER_KEY" {
			return "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", true
		}
		return "", false
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.CORS.AllowedOrigins) != 1 || cfg.CORS.AllowedOrigins[0] != "https://app.example.com" {
		t.Fatalf("cors.allowed_origins = %v", cfg.CORS.AllowedOrigins)
	}
}

func TestLoadConfigDefaultCORSOriginsEmpty(t *testing.T) {
	path := writeFile(t, "cors-default.yaml", strings.TrimSpace(`
issuer: https://auth.example.com
keys:
  master_key_env: POORTER_MASTER_KEY
`)+"\n")
	cfg, err := LoadConfig(path, func(name string) (string, bool) {
		if name == "POORTER_MASTER_KEY" {
			return "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", true
		}
		return "", false
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.CORS.AllowedOrigins) != 0 {
		t.Fatalf("default cors.allowed_origins = %v", cfg.CORS.AllowedOrigins)
	}
}

func TestCheckConfigRefusesWildcardCORSOrigin(t *testing.T) {
	path := writeFile(t, "cors-star.yaml", strings.TrimSpace(`
issuer: https://auth.example.com
cors:
  allowed_origins: ["*"]
keys:
  master_key_env: POORTER_MASTER_KEY
`)+"\n")
	got := runBin(t, []string{"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}, "check-config", "--config", path)
	if got.code == 0 {
		t.Fatal("expected non-zero exit")
	}
	if !strings.Contains(got.stderr, "cors.allowed_origins") {
		t.Fatalf("stderr = %q, want cors.allowed_origins", got.stderr)
	}
}

func TestCheckConfigRefusesCORSOriginWithPath(t *testing.T) {
	path := writeFile(t, "cors-path.yaml", strings.TrimSpace(`
issuer: https://auth.example.com
cors:
  allowed_origins: ["https://app.example.com/callback"]
keys:
  master_key_env: POORTER_MASTER_KEY
`)+"\n")
	got := runBin(t, []string{"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}, "check-config", "--config", path)
	if got.code == 0 {
		t.Fatal("expected non-zero exit")
	}
	if !strings.Contains(got.stderr, "cors.allowed_origins") {
		t.Fatalf("stderr = %q, want cors.allowed_origins", got.stderr)
	}
}
