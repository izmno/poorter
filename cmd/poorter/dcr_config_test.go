package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/izmno/poorter/internal/keys"
	"github.com/izmno/poorter/internal/store"
)

func TestLoadConfigDCRDisabledByDefault(t *testing.T) {
	path := writeFile(t, "dcr-default.yaml", strings.TrimSpace(`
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
	if cfg.DCR.Enabled {
		t.Fatal("dcr.enabled defaulted to true")
	}
	if cfg.DCR.RateLimit != 10 {
		t.Fatalf("dcr.rate_limit = %d, want 10", cfg.DCR.RateLimit)
	}
}

func TestCheckConfigRefusesZeroDCRRateLimit(t *testing.T) {
	path := writeFile(t, "dcr-rate.yaml", strings.TrimSpace(`
issuer: https://auth.example.com
dcr:
  rate_limit: 0
keys:
  master_key_env: POORTER_MASTER_KEY
`)+"\n")
	got := runBin(t, []string{"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}, "check-config", "--config", path)
	if got.code == 0 {
		t.Fatal("expected non-zero exit")
	}
	if !strings.Contains(got.stderr, "dcr.rate_limit") {
		t.Fatalf("stderr = %q, want dcr.rate_limit", got.stderr)
	}
}

func TestCheckConfigAcceptsEnabledDCR(t *testing.T) {
	path := writeFile(t, "dcr-on.yaml", strings.TrimSpace(`
issuer: https://auth.example.com
dcr:
  enabled: true
  redirect_uri_allowlist:
    - https://app.example.com/callback
  unused_expiry: 720h
  rate_limit: 10
keys:
  master_key_env: POORTER_MASTER_KEY
`)+"\n")
	got := runBin(t, []string{"POORTER_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}, "check-config", "--config", path)
	if got.code != 0 {
		t.Fatalf("exit %d, stderr %q", got.code, got.stderr)
	}
}

func TestProtocolHandlerDCRSwitchAndMetadata(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		dsn := filepath.Join(t.TempDir(), "dcr-serve.db")
		body := "issuer: https://auth.example.com\nstore:\n  driver: sqlite\n  dsn_env: POORTER_STORE_DSN\nkeys:\n  master_key_env: POORTER_MASTER_KEY\n"
		if enabled {
			body += "dcr:\n  enabled: true\n"
		}
		path := writeFile(t, "dcr-serve.yaml", body)
		cfg, err := LoadConfig(path, func(name string) (string, bool) {
			switch name {
			case "POORTER_MASTER_KEY":
				return testMasterKeyHex, true
			case "POORTER_STORE_DSN":
				return dsn, true
			default:
				return "", false
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		st, err := store.Open(context.Background(), store.DriverSQLite, dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		if _, err := st.Migrate(context.Background()); err != nil {
			t.Fatal(err)
		}
		master, err := keys.ParseMasterKey(testMasterKeyHex)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := keys.Generate(context.Background(), st, master, "rs256"); err != nil {
			t.Fatal(err)
		}
		handler, _, err := protocolHandler(cfg, st, newMetrics())
		if err != nil {
			t.Fatal(err)
		}
		reg := httptest.NewRequest(http.MethodPost, "/register", strings.NewReader(`{"client_name":"Example","redirect_uris":["http://127.0.0.1/callback"],"token_endpoint_auth_method":"none"}`))
		reg.Header.Set("Content-Type", "application/json")
		regRec := httptest.NewRecorder()
		handler.ServeHTTP(regRec, reg)
		metaReq := httptest.NewRequest(http.MethodGet, "/.well-known/oauth-authorization-server", nil)
		metaRec := httptest.NewRecorder()
		handler.ServeHTTP(metaRec, metaReq)
		var meta map[string]any
		if err := json.Unmarshal(metaRec.Body.Bytes(), &meta); err != nil {
			t.Fatal(err)
		}
		if enabled {
			if regRec.Code != http.StatusCreated {
				t.Fatalf("enabled register status = %d body %s", regRec.Code, regRec.Body.String())
			}
			if meta["registration_endpoint"] != "https://auth.example.com/register" {
				t.Fatalf("registration_endpoint = %v", meta["registration_endpoint"])
			}
			continue
		}
		if regRec.Code != http.StatusNotFound {
			t.Fatalf("disabled register status = %d", regRec.Code)
		}
		if _, ok := meta["registration_endpoint"]; ok {
			t.Fatal("disabled metadata listed registration_endpoint")
		}
		listed, err := st.ListRegisteredClients(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(listed) != 0 {
			t.Fatal("disabled register stored a client")
		}
	}
}
