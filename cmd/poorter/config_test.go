package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadConfigReadsSecretFromEnvironment(t *testing.T) {
	path := filepath.Join(t.TempDir(), "poorter.yaml")
	content := "issuer: https://auth.example.com\nkeys:\n  master_key_env: POORTER_TEST_SECRET\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	lookup := func(name string) (string, bool) {
		if name == "POORTER_TEST_SECRET" {
			return "s3cr3t-value", true
		}
		return "", false
	}
	cfg, err := LoadConfig(path, lookup)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Keys.MasterKey != "s3cr3t-value" {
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
