package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

var poorterBin string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "poorter-bin-")
	if err != nil {
		panic(err)
	}
	poorterBin = filepath.Join(dir, "poorter")
	cmd := exec.Command("go", "build", "-o", poorterBin, ".")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		_ = os.RemoveAll(dir)
		panic(err)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

type cmdResult struct {
	stdout string
	stderr string
	code   int
}

func runBin(t *testing.T, env []string, args ...string) cmdResult {
	t.Helper()
	cmd := exec.Command(poorterBin, args...)
	cmd.Env = append(os.Environ(), env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else {
			t.Fatalf("run %v: %v", args, err)
		}
	}
	return cmdResult{stdout: stdout.String(), stderr: stderr.String(), code: code}
}

func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestNoCommandPrintsCommandList(t *testing.T) {
	got := runBin(t, nil)
	if got.code == 0 {
		t.Fatal("expected non-zero exit")
	}
	if !strings.Contains(got.stderr, "check-config") {
		t.Fatalf("stderr does not list check-config:\n%s", got.stderr)
	}
	if got.stdout != "" {
		t.Fatalf("stdout = %q, want empty", got.stdout)
	}
}

func TestUnknownCommandPrintsCommandList(t *testing.T) {
	got := runBin(t, nil, "frobnicate")
	if got.code == 0 {
		t.Fatal("expected non-zero exit")
	}
	if !strings.Contains(got.stderr, "check-config") {
		t.Fatalf("stderr does not list check-config:\n%s", got.stderr)
	}
}

func TestValidConfigPasses(t *testing.T) {
	path := writeFile(t, "poorter.yaml", validConfigYAML())
	got := runBin(t, []string{
		"POORTER_TEST_SECRET=s3cr3t-value",
		"POORTER_STORE_DSN=dsn-value",
		"POORTER_MASTER_KEY=master-value",
	}, "check-config", "--config", path)
	if got.code != 0 {
		t.Fatalf("exit %d, stderr %q", got.code, got.stderr)
	}
	if strings.TrimSpace(got.stdout) != "config ok" {
		t.Fatalf("stdout = %q, want config ok", got.stdout)
	}
}

func TestUnknownKeyRefused(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "bad.yaml"), []byte("cleints: []\nissuer: https://auth.example.com\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(poorterBin, "check-config", "--config", "bad.yaml")
	cmd.Dir = dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err == nil {
		t.Fatal("expected non-zero exit")
	}
	if !strings.Contains(stderr.String(), `bad.yaml: unknown key "cleints"`) {
		t.Fatalf("stderr = %q, want bad.yaml: unknown key \"cleints\"", stderr.String())
	}
}

func TestUnknownNestedKeyRefused(t *testing.T) {
	path := writeFile(t, "nested.yaml", "issuer: https://auth.example.com\nstore:\n  driver: sqlite\n  extra: true\n")
	got := runBin(t, nil, "check-config", "--config", path)
	if got.code == 0 {
		t.Fatal("expected non-zero exit")
	}
	if !strings.Contains(got.stderr, `unknown key "store.extra"`) {
		t.Fatalf("stderr = %q, want nested unknown key", got.stderr)
	}
	if !strings.Contains(got.stderr, path) && !strings.Contains(got.stderr, "nested.yaml") {
		t.Fatalf("stderr does not name the file: %q", got.stderr)
	}
}

func TestMissingRequiredKeyRefused(t *testing.T) {
	path := writeFile(t, "missing-issuer.yaml", "listen: 127.0.0.1:8080\n")
	got := runBin(t, nil, "check-config", "--config", path)
	if got.code == 0 {
		t.Fatal("expected non-zero exit")
	}
	if !strings.Contains(got.stderr, "issuer") {
		t.Fatalf("stderr = %q, want missing key issuer", got.stderr)
	}

	empty := writeFile(t, "empty-issuer.yaml", "issuer: \"\"\n")
	got = runBin(t, nil, "check-config", "--config", empty)
	if got.code == 0 {
		t.Fatal("expected non-zero exit for empty required value")
	}
	if !strings.Contains(got.stderr, "issuer") {
		t.Fatalf("stderr = %q, want missing key issuer", got.stderr)
	}
}

func TestWrongTypeRefused(t *testing.T) {
	path := writeFile(t, "wrong-type.yaml", "issuer: https://auth.example.com\nclients: not-a-list\n")
	got := runBin(t, nil, "check-config", "--config", path)
	if got.code == 0 {
		t.Fatal("expected non-zero exit")
	}
	if !strings.Contains(got.stderr, "clients") {
		t.Fatalf("stderr = %q, want key clients", got.stderr)
	}
}

func TestInvalidYAMLRefused(t *testing.T) {
	path := writeFile(t, "broken.yaml", "issuer: [\n")
	got := runBin(t, nil, "check-config", "--config", path)
	if got.code == 0 {
		t.Fatal("expected non-zero exit")
	}
	if !strings.Contains(got.stderr, path) && !strings.Contains(got.stderr, "broken.yaml") {
		t.Fatalf("stderr = %q, want file name", got.stderr)
	}
}

func TestValueOutsideAllowedSetRefused(t *testing.T) {
	path := writeFile(t, "bad-driver.yaml", "issuer: https://auth.example.com\nstore:\n  driver: postgres\n")
	got := runBin(t, nil, "check-config", "--config", path)
	if got.code == 0 {
		t.Fatal("expected non-zero exit")
	}
	if !strings.Contains(got.stderr, "store.driver") {
		t.Fatalf("stderr = %q, want key store.driver", got.stderr)
	}
}

func TestMissingConfigFlagRefused(t *testing.T) {
	got := runBin(t, nil, "check-config")
	if got.code == 0 {
		t.Fatal("expected non-zero exit")
	}
	if !strings.Contains(got.stderr, "--config") {
		t.Fatalf("stderr = %q, want missing --config", got.stderr)
	}
}

func TestMissingFileRefused(t *testing.T) {
	got := runBin(t, nil, "check-config", "--config", "missing.yaml")
	if got.code == 0 {
		t.Fatal("expected non-zero exit")
	}
	if !strings.Contains(got.stderr, "missing.yaml") {
		t.Fatalf("stderr = %q, want missing.yaml", got.stderr)
	}
}

func TestUnreadableFileRefused(t *testing.T) {
	path := writeFile(t, "secret.yaml", "issuer: https://auth.example.com\n")
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0o644) })
	got := runBin(t, nil, "check-config", "--config", path)
	if got.code == 0 {
		t.Skip("process can still read a mode 000 file")
	}
	if !strings.Contains(got.stderr, path) {
		t.Fatalf("stderr = %q, want file name", got.stderr)
	}
}

func TestLiteralSecretRefused(t *testing.T) {
	path := writeFile(t, "literal.yaml", "issuer: https://auth.example.com\nkeys:\n  master_key_env: s3cr3t-value\n")
	got := runBin(t, []string{"POORTER_TEST_SECRET=s3cr3t-value"}, "check-config", "--config", path)
	if got.code == 0 {
		t.Fatal("expected non-zero exit")
	}
	if strings.Contains(got.stdout+got.stderr, "s3cr3t-value") {
		t.Fatal("output contained a secret value")
	}
	if !strings.Contains(got.stderr, "master_key_env") {
		t.Fatalf("stderr = %q, want secret key name", got.stderr)
	}
}

func TestMissingSecretEnvRefused(t *testing.T) {
	path := writeFile(t, "secret-ref.yaml", "issuer: https://auth.example.com\nkeys:\n  master_key_env: POORTER_TEST_SECRET\n")
	got := runBin(t, []string{"POORTER_TEST_SECRET="}, "check-config", "--config", path)
	if got.code == 0 {
		t.Fatal("expected non-zero exit for empty secret env")
	}
	if !strings.Contains(got.stderr, "master_key_env") {
		t.Fatalf("stderr = %q, want config key", got.stderr)
	}
	if !strings.Contains(got.stderr, "POORTER_TEST_SECRET") {
		t.Fatalf("stderr = %q, want environment variable name", got.stderr)
	}

	cmd := exec.Command(poorterBin, "check-config", "--config", path)
	cmd.Env = unsetEnv(os.Environ(), "POORTER_TEST_SECRET")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err == nil {
		t.Fatal("expected non-zero exit for unset secret env")
	}
	if !strings.Contains(stderr.String(), "master_key_env") || !strings.Contains(stderr.String(), "POORTER_TEST_SECRET") {
		t.Fatalf("stderr = %q, want key and variable", stderr.String())
	}
}

func TestErrorsNeverPrintSecret(t *testing.T) {
	path := writeFile(t, "other-error.yaml", "issuer: https://auth.example.com\ncleints: []\nkeys:\n  master_key_env: POORTER_TEST_SECRET\n")
	got := runBin(t, []string{"POORTER_TEST_SECRET=s3cr3t-value"}, "check-config", "--config", path)
	if got.code == 0 {
		t.Fatal("expected non-zero exit")
	}
	if strings.Contains(got.stdout+got.stderr, "s3cr3t-value") {
		t.Fatal("combined output contained the secret")
	}
}

func TestEmptyFileReportsMissingRequiredOrOK(t *testing.T) {
	path := writeFile(t, "empty.yaml", "")
	got := runBin(t, nil, "check-config", "--config", path)
	if got.code == 0 {
		if strings.TrimSpace(got.stdout) != "config ok" {
			t.Fatalf("stdout = %q, want config ok", got.stdout)
		}
		return
	}
	if !strings.Contains(got.stderr, "issuer") {
		t.Fatalf("stderr = %q, want a missing required key", got.stderr)
	}
}

func TestPreservedCIAndDocuments(t *testing.T) {
	root := repoRoot(t)
	ci, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(ci)
	for _, needle := range []string{"go test", "golangci-lint", "govulncheck"} {
		if !strings.Contains(text, needle) {
			t.Errorf("CI workflow no longer runs %s", needle)
		}
	}
	for _, rel := range []string{"LICENSE", ".gitignore", "README.md", "SECURITY.md", "CONTRIBUTING.md"} {
		if _, err := os.Stat(filepath.Join(root, rel)); err != nil {
			t.Errorf("%s: %v", rel, err)
		}
	}
}

func validConfigYAML() string {
	return strings.TrimSpace(`
issuer: https://auth.example.com
listen: 127.0.0.1:8080
clients:
  - id: example-app
    redirect_uris:
      - https://app.example.com/callback
connectors:
  - name: oidc
    issuer: https://idp.example.com
    client_id: poorter
    client_secret_env: POORTER_TEST_SECRET
    scopes:
      - openid
store:
  driver: sqlite
  dsn_env: POORTER_STORE_DSN
keys:
  master_key_env: POORTER_MASTER_KEY
`) + "\n"
}

func unsetEnv(env []string, key string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env))
	for _, item := range env {
		if strings.HasPrefix(item, prefix) {
			continue
		}
		out = append(out, item)
	}
	return out
}

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}
