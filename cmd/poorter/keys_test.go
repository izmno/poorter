package main

import (
	"encoding/base64"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/izmno/poorter/internal/keys"
	"github.com/izmno/poorter/internal/store"
)

const testMasterKeyHex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
const testMasterKeyHexB = "1123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

var createdKeyLine = regexp.MustCompile(`^created signing key ([0-9a-f]+) \((RS256|ES256|EdDSA)\)$`)

func TestKeysGenerateCreatesFirstRS256Key(t *testing.T) {
	for _, tc := range keysCLITargets(t) {
		t.Run(tc.name, func(t *testing.T) {
			cfg := writeKeysConfig(t, tc.driver, "")
			migrateKeysDB(t, cfg, tc.dsn)
			got := runBin(t, keysEnv(tc.dsn, testMasterKeyHex), "keys", "generate", "--config", cfg)
			if got.code != 0 {
				t.Fatalf("exit %d, stderr %q", got.code, got.stderr)
			}
			line := strings.TrimSpace(got.stdout)
			if !createdKeyLine.MatchString(line) {
				t.Fatalf("stdout = %q, want created signing key <kid> (RS256)", got.stdout)
			}
			if !strings.HasSuffix(line, "(RS256)") {
				t.Fatalf("stdout = %q, want RS256", got.stdout)
			}
			assertCLIOutputHasNoKeyMaterial(t, got, testMasterKeyHex)
			if count := signingKeyCount(t, tc.driver, tc.dsn); count != 1 {
				t.Fatalf("stored keys = %d, want 1", count)
			}
		})
	}
}

func TestKeysGenerateUsesConfiguredAlgorithm(t *testing.T) {
	cases := []struct {
		alg  string
		want string
	}{
		{alg: "es256", want: "(ES256)"},
		{alg: "eddsa", want: "(EdDSA)"},
	}
	for _, tc := range cases {
		t.Run(tc.alg, func(t *testing.T) {
			dsn := filepath.Join(t.TempDir(), "alg.db")
			cfg := writeKeysConfig(t, "sqlite", tc.alg)
			migrateKeysDB(t, cfg, dsn)
			got := runBin(t, keysEnv(dsn, testMasterKeyHex), "keys", "generate", "--config", cfg)
			if got.code != 0 {
				t.Fatalf("exit %d, stderr %q", got.code, got.stderr)
			}
			if !strings.HasSuffix(strings.TrimSpace(got.stdout), tc.want) {
				t.Fatalf("stdout = %q, want suffix %s", got.stdout, tc.want)
			}
		})
	}
}

func TestCheckConfigRefusesUnknownSigningAlgorithm(t *testing.T) {
	path := writeFile(t, "hs256.yaml", "issuer: https://auth.example.com\nkeys:\n  master_key_env: POORTER_MASTER_KEY\n  algorithm: hs256\n")
	got := runBin(t, []string{"POORTER_MASTER_KEY=" + testMasterKeyHex}, "check-config", "--config", path)
	if got.code == 0 {
		t.Fatal("expected non-zero exit")
	}
	if !strings.Contains(got.stderr, "keys.algorithm") {
		t.Fatalf("stderr = %q, want keys.algorithm", got.stderr)
	}
}

func TestKeysGenerateRefusesMissingMasterKey(t *testing.T) {
	dsn := filepath.Join(t.TempDir(), "missing.db")
	cfg := writeKeysConfig(t, "sqlite", "")
	migrateKeysDB(t, cfg, dsn)
	cmd := exec.Command(poorterBin, "keys", "generate", "--config", cfg)
	cmd.Env = append(unsetEnv(os.Environ(), "POORTER_MASTER_KEY"), "POORTER_STORE_DSN="+dsn)
	got := runCmd(t, cmd)
	if got.code == 0 {
		t.Fatal("expected non-zero exit")
	}
	if !strings.Contains(got.stderr, "POORTER_MASTER_KEY") {
		t.Fatalf("stderr = %q, want POORTER_MASTER_KEY", got.stderr)
	}
	if signingKeyCount(t, "sqlite", dsn) != 0 {
		t.Fatal("a key was stored without a master key")
	}

	empty := runBin(t, []string{"POORTER_MASTER_KEY=", "POORTER_STORE_DSN=" + dsn}, "keys", "generate", "--config", cfg)
	if empty.code == 0 {
		t.Fatal("expected non-zero exit for empty master key")
	}
	if !strings.Contains(empty.stderr, "POORTER_MASTER_KEY") {
		t.Fatalf("stderr = %q, want POORTER_MASTER_KEY", empty.stderr)
	}
}

func TestKeysRotateRefusesMissingMasterKey(t *testing.T) {
	dsn := filepath.Join(t.TempDir(), "rotate-missing.db")
	cfg := writeKeysConfig(t, "sqlite", "")
	migrateKeysDB(t, cfg, dsn)
	cmd := exec.Command(poorterBin, "keys", "rotate", "--config", cfg)
	cmd.Env = append(unsetEnv(os.Environ(), "POORTER_MASTER_KEY"), "POORTER_STORE_DSN="+dsn)
	got := runCmd(t, cmd)
	if got.code == 0 {
		t.Fatal("expected non-zero exit")
	}
	if !strings.Contains(got.stderr, "POORTER_MASTER_KEY") {
		t.Fatalf("stderr = %q, want POORTER_MASTER_KEY", got.stderr)
	}
}

func TestKeysRefuseInvalidMasterKey(t *testing.T) {
	dsn := filepath.Join(t.TempDir(), "bad-master.db")
	cfg := writeKeysConfig(t, "sqlite", "")
	migrateKeysDB(t, cfg, dsn)
	short := base64.StdEncoding.EncodeToString(make([]byte, 16))
	for _, value := range []string{short, "not-hex-or-base64"} {
		got := runBin(t, keysEnv(dsn, value), "keys", "generate", "--config", cfg)
		if got.code == 0 {
			t.Fatalf("value %q was accepted", value)
		}
		if !strings.Contains(got.stderr, "POORTER_MASTER_KEY") {
			t.Fatalf("stderr = %q, want POORTER_MASTER_KEY", got.stderr)
		}
		if strings.Contains(got.stdout+got.stderr, value) {
			t.Fatal("output contained the master key value")
		}
		if signingKeyCount(t, "sqlite", dsn) != 0 {
			t.Fatal("a key was stored with an invalid master key")
		}
	}

	ok := runBin(t, keysEnv(dsn, testMasterKeyHex), "keys", "generate", "--config", cfg)
	if ok.code != 0 {
		t.Fatalf("valid master key failed: exit %d, stderr %q", ok.code, ok.stderr)
	}

	startup := writeFile(t, "startup.yaml", "issuer: https://auth.example.com\nkeys:\n  master_key_env: POORTER_MASTER_KEY\n")
	bad := runBin(t, []string{"POORTER_MASTER_KEY=" + short}, "check-config", "--config", startup)
	if bad.code == 0 {
		t.Fatal("startup accepted a 16-byte master key")
	}
	if !strings.Contains(bad.stderr, "POORTER_MASTER_KEY") {
		t.Fatalf("stderr = %q, want POORTER_MASTER_KEY", bad.stderr)
	}
	if strings.Contains(bad.stdout+bad.stderr, short) {
		t.Fatal("startup error contained the master key value")
	}
}

func TestKeysRotateWrongMasterKeyHidesMaterial(t *testing.T) {
	dsn := filepath.Join(t.TempDir(), "wrong.db")
	cfg := writeKeysConfig(t, "sqlite", "")
	migrateKeysDB(t, cfg, dsn)
	gen := runBin(t, keysEnv(dsn, testMasterKeyHex), "keys", "generate", "--config", cfg)
	if gen.code != 0 {
		t.Fatalf("generate exit %d, stderr %q", gen.code, gen.stderr)
	}
	got := runBin(t, keysEnv(dsn, testMasterKeyHexB), "keys", "rotate", "--config", cfg)
	if got.code == 0 {
		t.Fatal("expected non-zero exit")
	}
	combined := got.stdout + got.stderr
	if strings.Contains(combined, testMasterKeyHex) || strings.Contains(combined, testMasterKeyHexB) {
		t.Fatal("output contained a master key")
	}
	assertCLIOutputHasNoKeyMaterial(t, got, testMasterKeyHexB)
	if signingKeyCount(t, "sqlite", dsn) != 1 {
		t.Fatal("wrong master key changed stored keys")
	}
}

func TestKeysRotateCreatesNextKey(t *testing.T) {
	for _, tc := range keysCLITargets(t) {
		t.Run(tc.name, func(t *testing.T) {
			cfg := writeKeysConfig(t, tc.driver, "")
			migrateKeysDB(t, cfg, tc.dsn)
			gen := runBin(t, keysEnv(tc.dsn, testMasterKeyHex), "keys", "generate", "--config", cfg)
			if gen.code != 0 {
				t.Fatalf("generate exit %d, stderr %q", gen.code, gen.stderr)
			}
			before := listCLISigningKeys(t, tc.driver, tc.dsn)
			if len(before) != 1 || !before[0].Signing {
				t.Fatalf("before rotate = %+v", before)
			}
			got := runBin(t, keysEnv(tc.dsn, testMasterKeyHex), "keys", "rotate", "--config", cfg)
			if got.code != 0 {
				t.Fatalf("rotate exit %d, stderr %q", got.code, got.stderr)
			}
			assertCLIOutputHasNoKeyMaterial(t, got, testMasterKeyHex)
			after := listCLISigningKeys(t, tc.driver, tc.dsn)
			if len(after) != 2 {
				t.Fatalf("after rotate count = %d", len(after))
			}
			var active store.SigningKey
			next := 0
			for _, key := range after {
				if key.Signing {
					active = key
				} else {
					next++
				}
			}
			if next != 1 {
				t.Fatalf("next keys = %d, want 1", next)
			}
			if active.Kid != before[0].Kid || active.PrivateKey != before[0].PrivateKey {
				t.Fatal("active key changed")
			}
			if !strings.Contains(got.stdout, "created next signing key") {
				t.Fatalf("stdout = %q, want created next signing key", got.stdout)
			}

			second := runBin(t, keysEnv(tc.dsn, testMasterKeyHex), "keys", "rotate", "--config", cfg)
			if second.code != 0 {
				t.Fatalf("second rotate exit %d, stderr %q", second.code, second.stderr)
			}
			assertCLIOutputHasNoKeyMaterial(t, second, testMasterKeyHex)
			if !strings.Contains(second.stdout, "activated signing key") {
				t.Fatalf("stdout = %q, want activated signing key", second.stdout)
			}
			promoted := listCLISigningKeys(t, tc.driver, tc.dsn)
			var signing store.SigningKey
			signingCount := 0
			for _, key := range promoted {
				if key.Signing {
					signing = key
					signingCount++
				}
			}
			if signingCount != 1 {
				t.Fatalf("signing keys = %d, want 1", signingCount)
			}
			if signing.Kid == before[0].Kid {
				t.Fatal("second rotate left the old key signing")
			}
			records, err := listCLIPublishedKeys(t, tc.driver, tc.dsn)
			if err != nil {
				t.Fatal(err)
			}
			retired := false
			for _, record := range records {
				if record.Kid == before[0].Kid {
					if record.RetiredAt.IsZero() {
						t.Fatal("retired key has no retirement time")
					}
					retired = true
				}
			}
			if !retired {
				t.Fatal("old key missing after second rotate")
			}
		})
	}
}

func TestKeysGenerateRefusesWhenKeyExists(t *testing.T) {
	dsn := filepath.Join(t.TempDir(), "exists.db")
	cfg := writeKeysConfig(t, "sqlite", "")
	migrateKeysDB(t, cfg, dsn)
	first := runBin(t, keysEnv(dsn, testMasterKeyHex), "keys", "generate", "--config", cfg)
	if first.code != 0 {
		t.Fatalf("generate exit %d, stderr %q", first.code, first.stderr)
	}
	got := runBin(t, keysEnv(dsn, testMasterKeyHex), "keys", "generate", "--config", cfg)
	if got.code == 0 {
		t.Fatal("expected non-zero exit")
	}
	if !strings.Contains(got.stderr, "keys rotate") {
		t.Fatalf("stderr = %q, want keys rotate", got.stderr)
	}
	if signingKeyCount(t, "sqlite", dsn) != 1 {
		t.Fatal("second generate stored another key")
	}
}

func TestKeysGeneratedPrivateParameters(t *testing.T) {
	master, err := keys.ParseMasterKey(testMasterKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	defer keys.Zero(master)
	for _, alg := range []string{"", "es256", "eddsa"} {
		dsn := filepath.Join(t.TempDir(), "params.db")
		cfg := writeKeysConfig(t, "sqlite", alg)
		migrateKeysDB(t, cfg, dsn)
		got := runBin(t, keysEnv(dsn, testMasterKeyHex), "keys", "generate", "--config", cfg)
		if got.code != 0 {
			t.Fatalf("alg %q exit %d, stderr %q", alg, got.code, got.stderr)
		}
		stored := listCLISigningKeys(t, "sqlite", dsn)
		if len(stored) != 1 {
			t.Fatalf("stored = %d", len(stored))
		}
		if err := keys.InspectPrivateKey(master, stored[0].Kid, stored[0].PrivateKey, stored[0].Alg); err != nil {
			t.Fatalf("alg %q: %v", alg, err)
		}
		if !strings.HasPrefix(stored[0].PrivateKey, keys.MasterKeyID(master)) {
			t.Fatal("stored private key does not start with the master key id")
		}
		if strings.Contains(stored[0].PrivateKey, "PRIVATE") {
			t.Fatal("stored private key contained plaintext")
		}
	}
}

func TestMigrateAppliesSigningKeyMigrationOnce(t *testing.T) {
	dsn := filepath.Join(t.TempDir(), "mig.db")
	cfg := writeKeysConfig(t, "sqlite", "")
	env := keysEnv(dsn, testMasterKeyHex)
	first := runBin(t, env, "migrate", "--config", cfg)
	if first.code != 0 {
		t.Fatalf("migrate exit %d, stderr %q", first.code, first.stderr)
	}
	rows := migrationRows(t, "sqlite", dsn)
	found := false
	for _, version := range rows {
		if version == "0002_signing_keys" {
			found = true
		}
	}
	if !found {
		t.Fatalf("migrations = %v, want 0002_signing_keys", rows)
	}
	second := runBin(t, env, "migrate", "--config", cfg)
	if second.code != 0 {
		t.Fatalf("second migrate exit %d, stderr %q", second.code, second.stderr)
	}
	if strings.TrimSpace(second.stdout) != "no pending migrations" {
		t.Fatalf("stdout = %q", second.stdout)
	}
}

type keysCLITarget struct {
	name   string
	driver string
	dsn    string
}

func keysCLITargets(t *testing.T) []keysCLITarget {
	t.Helper()
	return []keysCLITarget{
		{name: "sqlite", driver: "sqlite", dsn: filepath.Join(t.TempDir(), "cli-keys.db")},
		{name: "mysql", driver: "mysql", dsn: newCLIMySQLDatabase(t)},
	}
}

func writeKeysConfig(t *testing.T, driver, algorithm string) string {
	t.Helper()
	body := "issuer: https://auth.example.com\nstore:\n  driver: " + driver + "\n  dsn_env: POORTER_STORE_DSN\nkeys:\n  master_key_env: POORTER_MASTER_KEY\n"
	if algorithm != "" {
		body += "  algorithm: " + algorithm + "\n"
	}
	return writeFile(t, "keys.yaml", body)
}

func keysEnv(dsn, master string) []string {
	return []string{
		"POORTER_MASTER_KEY=" + master,
		"POORTER_STORE_DSN=" + dsn,
	}
}

func migrateKeysDB(t *testing.T, cfg, dsn string) {
	t.Helper()
	got := runBin(t, keysEnv(dsn, testMasterKeyHex), "migrate", "--config", cfg)
	if got.code != 0 {
		t.Fatalf("migrate exit %d, stderr %q", got.code, got.stderr)
	}
}

func signingKeyCount(t *testing.T, driver, dsn string) int {
	t.Helper()
	return len(listCLISigningKeys(t, driver, dsn))
}

func listCLISigningKeys(t *testing.T, driver, dsn string) []store.SigningKey {
	t.Helper()
	st, err := store.Open(t.Context(), driver, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	got, err := st.ListSigningKeys(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func listCLIPublishedKeys(t *testing.T, driver, dsn string) ([]store.PublishedKeyRecord, error) {
	t.Helper()
	st, err := store.Open(t.Context(), driver, dsn)
	if err != nil {
		return nil, err
	}
	defer func() { _ = st.Close() }()
	return st.ListPublishedKeyRecords(t.Context())
}

func assertCLIOutputHasNoKeyMaterial(t *testing.T, got cmdResult, master string) {
	t.Helper()
	combined := got.stdout + got.stderr
	if strings.Contains(combined, master) {
		t.Fatal("output contained the master key")
	}
	if strings.Contains(combined, "PRIVATE KEY") || strings.Contains(strings.ToLower(combined), "private") && strings.Contains(combined, "BEGIN") {
		t.Fatal("output contained private key material")
	}
	raw, err := hex.DecodeString(master)
	if err == nil && strings.Contains(combined, string(raw)) {
		t.Fatal("output contained raw master key bytes")
	}
}

func runCmd(t *testing.T, cmd *exec.Cmd) cmdResult {
	t.Helper()
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else {
			t.Fatalf("run: %v", err)
		}
	}
	return cmdResult{stdout: stdout.String(), stderr: stderr.String(), code: code}
}
