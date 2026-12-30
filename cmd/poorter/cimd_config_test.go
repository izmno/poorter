package main

import (
	"strings"
	"testing"
)

func TestCheckConfigDefaultCIMDModeAllowlist(t *testing.T) {
	path := writeFile(t, "cimd-default.yaml", strings.TrimSpace(`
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
	if cfg.CIMD.Mode != "allowlist" {
		t.Fatalf("cimd.mode = %q, want allowlist", cfg.CIMD.Mode)
	}
}

func TestCheckConfigRefusesOpenCIMDMode(t *testing.T) {
	path := writeFile(t, "cimd-open.yaml", strings.TrimSpace(`
issuer: https://auth.example.com
cimd:
  mode: open
keys:
  master_key_env: POORTER_MASTER_KEY
`)+"\n")
	got := runBin(t, []string{"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}, "check-config", "--config", path)
	if got.code == 0 {
		t.Fatal("expected non-zero exit")
	}
	if !strings.Contains(got.stderr, "cimd.mode") {
		t.Fatalf("stderr = %q, want cimd.mode", got.stderr)
	}
}

func TestCheckConfigRefusesBareStarCIMDPattern(t *testing.T) {
	path := writeFile(t, "cimd-star.yaml", strings.TrimSpace(`
issuer: https://auth.example.com
cimd:
  mode: pattern
  patterns: ["*"]
keys:
  master_key_env: POORTER_MASTER_KEY
`)+"\n")
	got := runBin(t, []string{"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}, "check-config", "--config", path)
	if got.code == 0 {
		t.Fatal("expected non-zero exit")
	}
	if !strings.Contains(got.stderr, "cimd.patterns") {
		t.Fatalf("stderr = %q, want cimd.patterns", got.stderr)
	}
}

func TestCheckConfigAcceptsCIMDAllowlist(t *testing.T) {
	path := writeFile(t, "cimd-allowlist.yaml", strings.TrimSpace(`
issuer: https://auth.example.com
cimd:
  mode: allowlist
  allowlist:
    - url: https://client.example.com/oauth.json
      redirect_uris: ["http://127.0.0.1/callback"]
keys:
  master_key_env: POORTER_MASTER_KEY
`)+"\n")
	got := runBin(t, []string{"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}, "check-config", "--config", path)
	if got.code != 0 {
		t.Fatalf("exit %d, stderr %q", got.code, got.stderr)
	}
}

func TestCheckConfigAcceptsCIMDPattern(t *testing.T) {
	path := writeFile(t, "cimd-pattern.yaml", strings.TrimSpace(`
issuer: https://auth.example.com
cimd:
  mode: pattern
  patterns: ["*.example.com"]
keys:
  master_key_env: POORTER_MASTER_KEY
`)+"\n")
	got := runBin(t, []string{"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}, "check-config", "--config", path)
	if got.code != 0 {
		t.Fatalf("exit %d, stderr %q", got.code, got.stderr)
	}
}

func TestCheckConfigRefusesEmptyCIMDMode(t *testing.T) {
	path := writeFile(t, "cimd-empty-mode.yaml", strings.TrimSpace(`
issuer: https://auth.example.com
cimd:
  mode: ""
keys:
  master_key_env: POORTER_MASTER_KEY
`)+"\n")
	got := runBin(t, []string{"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}, "check-config", "--config", path)
	if got.code == 0 {
		t.Fatal("expected non-zero exit")
	}
	if !strings.Contains(got.stderr, "cimd.mode") {
		t.Fatalf("stderr = %q, want cimd.mode", got.stderr)
	}
}

func TestCheckConfigRefusesUnknownCIMDModeName(t *testing.T) {
	path := writeFile(t, "cimd-unknown.yaml", strings.TrimSpace(`
issuer: https://auth.example.com
cimd:
  mode: anything
keys:
  master_key_env: POORTER_MASTER_KEY
`)+"\n")
	got := runBin(t, []string{"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}, "check-config", "--config", path)
	if got.code == 0 {
		t.Fatal("expected non-zero exit")
	}
	if !strings.Contains(got.stderr, "cimd.mode") {
		t.Fatalf("stderr = %q, want cimd.mode", got.stderr)
	}
}
