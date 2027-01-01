package main

import (
	"strings"
	"testing"
)

func TestLoadConfigReadsAllowedResources(t *testing.T) {
	path := writeFile(t, "resources.yaml", strings.TrimSpace(`
issuer: https://auth.example.com
allowed_resources:
  - https://mcp.example.com/mcp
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
	if len(cfg.AllowedResources) != 1 || cfg.AllowedResources[0] != "https://mcp.example.com/mcp" {
		t.Fatalf("allowed_resources = %v", cfg.AllowedResources)
	}
}

func TestRES13ConfigRejectsInvalidAllowedResource(t *testing.T) {
	for _, value := range []string{
		"https://mcp.example.com/mcp#x",
		"not-a-uri",
		"/relative",
	} {
		path := writeFile(t, "bad-resource.yaml", strings.TrimSpace(`
issuer: https://auth.example.com
allowed_resources:
  - `+value+`
keys:
  master_key_env: POORTER_MASTER_KEY
`)+"\n")
		_, err := LoadConfig(path, func(name string) (string, bool) {
			if name == "POORTER_MASTER_KEY" {
				return "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", true
			}
			return "", false
		})
		if err == nil {
			t.Fatalf("allowed resource %q was accepted", value)
		}
		if !strings.Contains(err.Error(), "allowed_resources") {
			t.Fatalf("error = %q, want allowed_resources", err.Error())
		}
	}
}
