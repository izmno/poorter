package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSignupPolicyDefaultsToInvite(t *testing.T) {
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
	if cfg.Signup.Policy != "invite" {
		t.Fatalf("policy = %q, want invite", cfg.Signup.Policy)
	}
}

func TestSignupPolicyRejectsUnknownValue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "poorter.yaml")
	content := "issuer: https://auth.example.com\nsignup:\n  policy: everyone\nkeys:\n  master_key_env: POORTER_TEST_SECRET\n"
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
		t.Fatal("unknown signup policy was accepted")
	}
}
