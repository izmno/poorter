package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/izmno/poorter/internal/oidc"
	"github.com/izmno/poorter/internal/store"
)

func TestServeInvalidConfigDoesNotListen(t *testing.T) {
	dir := t.TempDir()
	addr := freeListenAddr(t)
	body := "cleints: []\nissuer: https://auth.example.com\nlisten: " + addr + "\n"
	if err := os.WriteFile(filepath.Join(dir, "bad.yaml"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(poorterBin, "serve", "--config", "bad.yaml")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "POORTER_MASTER_KEY="+testMasterKeyHex)
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err == nil {
		t.Fatal("expected non-zero exit")
	}
	if !strings.Contains(stderr.String(), "cleints") {
		t.Fatalf("stderr = %q, want cleints", stderr.String())
	}
	if portOpen(addr) {
		t.Fatal("serve opened a port after a config error")
	}
}

func TestServeRefusesMissingSigningKey(t *testing.T) {
	dsn := filepath.Join(t.TempDir(), "nokey.db")
	cfg := writeServeConfig(t, dsn, freeListenAddr(t))
	migrateKeysDB(t, cfg, dsn)
	got := runBin(t, keysEnv(dsn, testMasterKeyHex), "serve", "--config", cfg)
	if got.code == 0 {
		t.Fatal("expected non-zero exit")
	}
	if !strings.Contains(got.stderr, "no signing key exists") {
		t.Fatalf("stderr = %q, want no signing key exists", got.stderr)
	}
	assertCLIOutputHasNoKeyMaterial(t, got, testMasterKeyHex)
}

func TestServeRefusesWrongMasterKeyWithoutMaterial(t *testing.T) {
	dsn := filepath.Join(t.TempDir(), "wrong-master.db")
	listen := freeListenAddr(t)
	cfg := writeServeConfig(t, dsn, listen)
	migrateKeysDB(t, cfg, dsn)
	gen := runBin(t, keysEnv(dsn, testMasterKeyHex), "keys", "generate", "--config", cfg)
	if gen.code != 0 {
		t.Fatalf("generate exit %d, stderr %q", gen.code, gen.stderr)
	}
	got := runBin(t, keysEnv(dsn, testMasterKeyHexB), "serve", "--config", cfg)
	if got.code == 0 {
		t.Fatal("expected non-zero exit")
	}
	if strings.Contains(got.stdout+got.stderr, testMasterKeyHex) || strings.Contains(got.stdout+got.stderr, testMasterKeyHexB) {
		t.Fatal("output contained a master key")
	}
	assertCLIOutputHasNoKeyMaterial(t, got, testMasterKeyHexB)
	if portOpen(listen) {
		t.Fatal("serve listened with the wrong master key")
	}
}

func TestServeDiscoveryAndJWKS(t *testing.T) {
	dsn := filepath.Join(t.TempDir(), "serve.db")
	listen := freeListenAddr(t)
	cfg := writeServeConfig(t, dsn, listen)
	migrateKeysDB(t, cfg, dsn)
	gen := runBin(t, keysEnv(dsn, testMasterKeyHex), "keys", "generate", "--config", cfg)
	if gen.code != 0 {
		t.Fatalf("generate exit %d, stderr %q", gen.code, gen.stderr)
	}

	proc := startServe(t, cfg, dsn, testMasterKeyHex)
	defer proc.stop()

	health := getURL(t, "http://"+listen+"/healthz")
	if health.status != http.StatusOK || strings.TrimSpace(health.body) != "ok" {
		t.Fatalf("healthz status = %d body %q", health.status, health.body)
	}
	ready := getURL(t, "http://"+listen+"/readyz")
	if ready.status != http.StatusOK || strings.TrimSpace(ready.body) != "ok" {
		t.Fatalf("readyz status = %d body %q", ready.status, ready.body)
	}
	metrics := getURL(t, "http://"+listen+"/metrics")
	if metrics.status != http.StatusOK || !strings.Contains(metrics.body, "poorter_token_errors_total") {
		t.Fatalf("metrics status = %d body %q", metrics.status, metrics.body)
	}

	disc := getURL(t, "http://"+listen+"/.well-known/openid-configuration")
	if disc.status != http.StatusOK {
		t.Fatalf("discovery status = %d", disc.status)
	}
	if disc.header.Get("Content-Type") != "application/json" {
		t.Fatalf("Content-Type = %q", disc.header.Get("Content-Type"))
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(disc.body), &body); err != nil {
		t.Fatal(err)
	}
	if body["issuer"] != "https://auth.example.com" {
		t.Fatalf("issuer = %v", body["issuer"])
	}
	if body["authorization_endpoint"] != "https://auth.example.com/authorize" {
		t.Fatalf("authorization_endpoint = %v", body["authorization_endpoint"])
	}
	if body["token_endpoint"] != "https://auth.example.com/token" {
		t.Fatalf("token_endpoint = %v", body["token_endpoint"])
	}
	if got, _ := body["grant_types_supported"].([]any); len(got) != 2 || got[0] != "authorization_code" || got[1] != "refresh_token" {
		t.Fatalf("grant_types_supported = %v", body["grant_types_supported"])
	}
	if body["userinfo_endpoint"] != "https://auth.example.com/userinfo" {
		t.Fatalf("userinfo_endpoint = %v", body["userinfo_endpoint"])
	}
	if body["revocation_endpoint"] != "https://auth.example.com/revoke" {
		t.Fatalf("revocation_endpoint = %v", body["revocation_endpoint"])
	}
	if body["end_session_endpoint"] != "https://auth.example.com/logout" {
		t.Fatalf("end_session_endpoint = %v", body["end_session_endpoint"])
	}

	userinfo := getURL(t, "http://"+listen+"/userinfo")
	if userinfo.status != http.StatusUnauthorized {
		t.Fatalf("userinfo status = %d", userinfo.status)
	}
	if !strings.HasPrefix(userinfo.header.Get("WWW-Authenticate"), "Bearer") {
		t.Fatalf("userinfo WWW-Authenticate = %q", userinfo.header.Get("WWW-Authenticate"))
	}
	if userinfo.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("userinfo Cache-Control = %q", userinfo.header.Get("Cache-Control"))
	}
	if got, _ := body["response_types_supported"].([]any); len(got) != 1 || got[0] != "code" {
		t.Fatalf("response_types_supported = %v", body["response_types_supported"])
	}

	unknown := getURL(t, "http://"+listen+"/authorize?response_type=code&client_id=ghost&redirect_uri=https://app.example.com/callback&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256")
	if unknown.status != http.StatusBadRequest {
		t.Fatalf("unknown client status = %d", unknown.status)
	}
	if unknown.header.Get("Location") != "" {
		t.Fatalf("unknown client redirected to %q", unknown.header.Get("Location"))
	}

	meta := getURL(t, "http://"+listen+"/.well-known/oauth-authorization-server")
	if meta.status != http.StatusOK {
		t.Fatalf("metadata status = %d", meta.status)
	}
	var metaBody map[string]any
	if err := json.Unmarshal([]byte(meta.body), &metaBody); err != nil {
		t.Fatal(err)
	}
	if metaBody["issuer"] != "https://auth.example.com" {
		t.Fatalf("metadata issuer = %v", metaBody["issuer"])
	}
	if metaBody["authorization_endpoint"] != "https://auth.example.com/authorize" {
		t.Fatalf("metadata authorization_endpoint = %v", metaBody["authorization_endpoint"])
	}
	if got, _ := metaBody["response_types_supported"].([]any); len(got) != 1 || got[0] != "code" {
		t.Fatalf("metadata response_types_supported = %v", metaBody["response_types_supported"])
	}
	if got, _ := metaBody["grant_types_supported"].([]any); len(got) != 2 || got[0] != "authorization_code" || got[1] != "refresh_token" {
		t.Fatalf("metadata grant_types_supported = %v", metaBody["grant_types_supported"])
	}

	jwks := getURL(t, "http://"+listen+"/jwks")
	if jwks.status != http.StatusOK {
		t.Fatalf("jwks status = %d", jwks.status)
	}
	var keysDoc map[string]any
	if err := json.Unmarshal([]byte(jwks.body), &keysDoc); err != nil {
		t.Fatal(err)
	}
	list, _ := keysDoc["keys"].([]any)
	if len(list) != 1 {
		t.Fatalf("keys = %d", len(list))
	}

	rotate := runBin(t, keysEnv(dsn, testMasterKeyHex), "keys", "rotate", "--config", cfg)
	if rotate.code != 0 {
		t.Fatalf("rotate exit %d, stderr %q", rotate.code, rotate.stderr)
	}
	jwks = getURL(t, "http://"+listen+"/jwks")
	if err := json.Unmarshal([]byte(jwks.body), &keysDoc); err != nil {
		t.Fatal(err)
	}
	list, _ = keysDoc["keys"].([]any)
	if len(list) != 2 {
		t.Fatalf("after rotate keys = %d", len(list))
	}

	req, err := http.NewRequest(http.MethodPost, "http://"+listen+"/jwks", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST /jwks status = %d", resp.StatusCode)
	}
}

func TestServeStopsOnSIGTERM(t *testing.T) {
	dsn := filepath.Join(t.TempDir(), "sigterm.db")
	listen := freeListenAddr(t)
	cfg := writeServeConfig(t, dsn, listen)
	migrateKeysDB(t, cfg, dsn)
	gen := runBin(t, keysEnv(dsn, testMasterKeyHex), "keys", "generate", "--config", cfg)
	if gen.code != 0 {
		t.Fatalf("generate exit %d, stderr %q", gen.code, gen.stderr)
	}
	proc := startServe(t, cfg, dsn, testMasterKeyHex)
	defer proc.stop()

	got := getURL(t, "http://"+listen+"/jwks")
	if got.status != http.StatusOK {
		t.Fatalf("jwks status = %d", got.status)
	}
	if err := proc.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	code := proc.wait(t, 5*time.Second)
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, proc.stderr.String())
	}
}

func TestServeShutdownFinishesInFlightRequest(t *testing.T) {
	dsn := filepath.Join(t.TempDir(), "inflight.db")
	cfg := writeServeConfig(t, dsn, "127.0.0.1:0")
	migrateKeysDB(t, cfg, dsn)
	gen := runBin(t, keysEnv(dsn, testMasterKeyHex), "keys", "generate", "--config", cfg)
	if gen.code != 0 {
		t.Fatalf("generate exit %d, stderr %q", gen.code, gen.stderr)
	}
	st, err := store.Open(t.Context(), "sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	started := make(chan struct{})
	release := make(chan struct{})
	handler := oidc.New(oidc.Options{
		Issuer: "https://auth.example.com",
		Keys: blockingKeys{
			inner:   st,
			started: started,
			release: release,
		},
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := newHTTPServer(ln.Addr().String(), handler)
	errCh := make(chan error, 1)
	go func() { errCh <- server.Serve(ln) }()

	done := make(chan int, 1)
	go func() {
		resp, err := http.Get("http://" + ln.Addr().String() + "/jwks")
		if err != nil {
			done <- 0
			return
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		done <- resp.StatusCode
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("request did not start")
	}
	shutdownDone := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		shutdownDone <- server.Shutdown(ctx)
	}()
	close(release)
	select {
	case status := <-done:
		if status != http.StatusOK {
			t.Fatalf("in-flight status = %d", status)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("in-flight request did not finish")
	}
	if err := <-shutdownDone; err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil && err != http.ErrServerClosed {
		t.Fatal(err)
	}
}

type blockingKeys struct {
	inner   *store.SQLStore
	started chan struct{}
	release chan struct{}
}

func (b blockingKeys) ListPublishedKeyRecords(ctx context.Context) ([]store.PublishedKeyRecord, error) {
	close(b.started)
	<-b.release
	return b.inner.ListPublishedKeyRecords(ctx)
}

func TestHTTPServerTimeoutsAndHeaderLimit(t *testing.T) {
	server := newHTTPServer("127.0.0.1:0", http.NewServeMux())
	if server.ReadHeaderTimeout <= 0 || server.ReadTimeout <= 0 || server.WriteTimeout <= 0 || server.IdleTimeout <= 0 {
		t.Fatalf("timeouts = %+v", server)
	}
	if server.MaxHeaderBytes <= 0 || server.MaxHeaderBytes > 1<<20 {
		t.Fatalf("MaxHeaderBytes = %d", server.MaxHeaderBytes)
	}
}

func writeServeConfig(t *testing.T, dsn, listen string) string {
	t.Helper()
	body := "issuer: https://auth.example.com\nlisten: " + listen + "\nstore:\n  driver: sqlite\n  dsn_env: POORTER_STORE_DSN\nkeys:\n  master_key_env: POORTER_MASTER_KEY\n"
	return writeFile(t, "serve.yaml", body)
}

func freeListenAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	return addr
}

func portOpen(addr string) bool {
	conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type serveProc struct {
	cmd    *exec.Cmd
	stdout *lockedBuffer
	stderr *lockedBuffer
}

func startServe(t *testing.T, cfg, dsn, master string) *serveProc {
	t.Helper()
	cmd := exec.Command(poorterBin, "serve", "--config", cfg)
	cmd.Env = append(os.Environ(), keysEnv(dsn, master)...)
	stdout := &lockedBuffer{}
	stderr := &lockedBuffer{}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	proc := &serveProc{cmd: cmd, stdout: stdout, stderr: stderr}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(stdout.String(), "listening on ") {
			return proc
		}
		if cmd.ProcessState != nil && cmd.ProcessState.Exited() {
			t.Fatalf("serve exited early: %s", stderr.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	proc.stop()
	t.Fatalf("serve did not start: stdout %q stderr %q", stdout.String(), stderr.String())
	return nil
}

func (p *serveProc) stop() {
	if p == nil || p.cmd.Process == nil {
		return
	}
	_ = p.cmd.Process.Signal(syscall.SIGTERM)
	_, _ = p.cmd.Process.Wait()
}

func (p *serveProc) wait(t *testing.T, timeout time.Duration) int {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- p.cmd.Wait() }()
	select {
	case err := <-done:
		if err == nil {
			return 0
		}
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode()
		}
		t.Fatal(err)
	case <-time.After(timeout):
		_ = p.cmd.Process.Kill()
		t.Fatal("serve did not exit")
	}
	return 1
}

type httpResult struct {
	status int
	body   string
	header http.Header
}

func getURL(t *testing.T, url string) httpResult {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return httpResult{status: resp.StatusCode, body: string(body), header: resp.Header.Clone()}
}
