package fetch

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	publicV4 = "1.1.1.1"
	docHost  = "client.example.com"
	docPath  = "/client.json"
)

func TestFetch01SuccessReturnsBodyAndHeaders(t *testing.T) {
	body := strings.Repeat("a", 300)
	env := startEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept") != "application/json" {
			t.Errorf("Accept = %q", r.Header.Get("Accept"))
		}
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Errorf("request carried credentials")
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Doc", "client")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, body)
	}))

	got, err := env.client.Fetch(context.Background(), env.docURL())
	if err != nil {
		t.Fatal(err)
	}
	if string(got.Body) != body {
		t.Fatalf("body length %d, want 300", len(got.Body))
	}
	if got.Header.Get("X-Doc") != "client" {
		t.Fatalf("headers = %v", got.Header)
	}
	if env.requests.Load() != 1 {
		t.Fatalf("requests = %d", env.requests.Load())
	}
}

func TestPostFormUsesSameSSRFSafeClient(t *testing.T) {
	env := startEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s", r.Method)
		}
		if r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			t.Errorf("Content-Type = %q", r.Header.Get("Content-Type"))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	got, err := env.client.PostForm(context.Background(), env.docURL(), "grant_type=authorization_code")
	if err != nil {
		t.Fatal(err)
	}
	if string(got.Body) != `{"ok":true}` {
		t.Fatalf("body = %q", got.Body)
	}
}

func TestCheckURLRefusesInvalidMetadataURL(t *testing.T) {
	if err := CheckURL("https://client.example.com/client.json"); err != nil {
		t.Fatalf("valid metadata URL was refused: %v", err)
	}
	if err := CheckURL("https://client.example.com/"); !errors.Is(err, ErrInvalidURL) {
		t.Fatalf("root path err = %v, want ErrInvalidURL", err)
	}
}

func TestFetch02URLRulesRefuseWithoutConnecting(t *testing.T) {
	env := startEnv(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("server received a request for a refused URL")
	}))
	cases := []string{
		"http://client.example.com/client.json",
		"https://client.example.com/",
		"https://client.example.com",
		"https://u:p@client.example.com/c.json",
		"https://client.example.com/c.json#f",
		"https://client.example.com/a/../c.json",
	}
	for _, raw := range cases {
		_, err := env.client.Fetch(context.Background(), raw)
		if !errors.Is(err, ErrInvalidURL) {
			t.Errorf("%s: err = %v, want ErrInvalidURL", raw, err)
		}
	}
	if env.lookups.Load() != 0 {
		t.Fatalf("resolver was called %d times", env.lookups.Load())
	}
	if env.dials.Load() != 0 {
		t.Fatalf("dialer was called %d times", env.dials.Load())
	}
	if env.requests.Load() != 0 {
		t.Fatalf("server requests = %d", env.requests.Load())
	}
}

func TestFetch03AcceptHeaderAndNon200Status(t *testing.T) {
	var sawAccept atomic.Value
	env := startEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAccept.Store(r.Header.Get("Accept"))
		http.NotFound(w, r)
	}))

	_, err := env.client.Fetch(context.Background(), env.docURL())
	if !errors.Is(err, ErrStatus) {
		t.Fatalf("err = %v, want ErrStatus", err)
	}
	if sawAccept.Load() != "application/json" {
		t.Fatalf("Accept = %v", sawAccept.Load())
	}
	code, ok := StatusCode(err)
	if !ok || code != http.StatusNotFound {
		t.Fatalf("StatusCode = %d, %v, want 404", code, ok)
	}
	var status *StatusError
	if !errors.As(err, &status) || status.Code != http.StatusNotFound {
		t.Fatalf("err = %v, want StatusError 404", err)
	}
}

func TestFetchStatusErrorReports5xx(t *testing.T) {
	env := startEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "no", http.StatusBadGateway)
	}))
	_, err := env.client.Fetch(context.Background(), env.docURL())
	if !errors.Is(err, ErrStatus) {
		t.Fatalf("err = %v, want ErrStatus", err)
	}
	code, ok := StatusCode(err)
	if !ok || code != http.StatusBadGateway {
		t.Fatalf("StatusCode = %d, %v, want 502", code, ok)
	}
}

func TestNewWithOptionsUsesSuppliedDialer(t *testing.T) {
	env := startEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	client := NewWithOptions(Options{
		Resolver:  env.resolver,
		Dial:      env.dial.DialContext,
		TLSConfig: &tls.Config{RootCAs: env.roots, MinVersion: tls.VersionTLS12},
	})
	got, err := client.Fetch(context.Background(), env.docURL())
	if err != nil {
		t.Fatal(err)
	}
	if string(got.Body) != `{"ok":true}` {
		t.Fatalf("body = %s", got.Body)
	}
}

func TestFetch04RedirectIsNotFollowed(t *testing.T) {
	var targetHits atomic.Int32
	var targetPort string
	env := startEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://other.example.com:"+targetPort+"/c.json", http.StatusFound)
	}))
	target := env.startExtra(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		targetHits.Add(1)
	}))
	_, port, err := net.SplitHostPort(target.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	targetPort = port
	env.resolver.set("other.example.com", publicV4)
	env.dial.byPort[targetPort] = target.Listener.Addr().String()

	_, err = env.client.Fetch(context.Background(), env.docURL())
	if !errors.Is(err, ErrStatus) {
		t.Fatalf("err = %v, want ErrStatus", err)
	}
	if targetHits.Load() != 0 {
		t.Fatalf("redirect target received %d requests", targetHits.Load())
	}
	if env.resolver.lookedUp("other.example.com") {
		t.Fatal("redirect target host was resolved")
	}
}

func TestFetch05SizeLimit(t *testing.T) {
	okBody := strings.Repeat("b", MaxBodyBytes)
	env := startEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, okBody)
	}))
	got, err := env.client.Fetch(context.Background(), env.docURL())
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Body) != MaxBodyBytes {
		t.Fatalf("body length %d, want %d", len(got.Body), MaxBodyBytes)
	}

	tooBig := startEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, strings.Repeat("c", MaxBodyBytes+1))
	}))
	_, err = tooBig.client.Fetch(context.Background(), tooBig.docURL())
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
}

func TestFetch06SlowBodyTimesOut(t *testing.T) {
	env := startEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		flusher, _ := w.(http.Flusher)
		for i := 0; i < 10; i++ {
			if _, err := io.WriteString(w, "x"); err != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
			select {
			case <-r.Context().Done():
				return
			case <-time.After(time.Second):
			}
		}
	}))

	start := time.Now()
	_, err := env.client.Fetch(context.Background(), env.docURL())
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("slow body succeeded")
	}
	if elapsed > 6*time.Second {
		t.Fatalf("timeout took %s, want within 6s", elapsed)
	}
	if !errors.Is(err, ErrTimeout) && !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want timeout", err)
	}
}

func TestFetch07SpecialUseAddressesRefused(t *testing.T) {
	cases := []string{
		"127.0.0.1",
		"169.254.169.254",
		"10.0.0.1",
		"::1",
		"::ffff:127.0.0.1",
		"192.168.0.1",
		"fe80::1",
		"fc00::1",
		"224.0.0.1",
		"ff02::1",
	}
	for _, addr := range cases {
		t.Run(addr, func(t *testing.T) {
			env := startEnv(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Error("server received a request for a special-use address")
			}))
			env.resolver.set(docHost, addr)
			_, err := env.client.Fetch(context.Background(), env.docURL())
			if !errors.Is(err, ErrSpecialUse) {
				t.Fatalf("err = %v, want ErrSpecialUse", err)
			}
			if env.dials.Load() != 0 {
				t.Fatalf("dialer was called for %s", addr)
			}
			if env.requests.Load() != 0 {
				t.Fatalf("server requests = %d", env.requests.Load())
			}
		})
	}
}

func TestFetch08DialTimeCheckCatchesRebinding(t *testing.T) {
	env := startEnv(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("server received a request after DNS rebinding")
	}))
	env.resolver.script(docHost, []string{publicV4}, []string{"127.0.0.1"})

	_, err := env.client.Fetch(context.Background(), env.docURL())
	if !errors.Is(err, ErrSpecialUse) {
		t.Fatalf("err = %v, want ErrSpecialUse", err)
	}
	if env.dials.Load() != 0 {
		t.Fatal("dialer connected after the rebinding answer")
	}
	if env.requests.Load() != 0 {
		t.Fatalf("server requests = %d", env.requests.Load())
	}
}

func TestFetch08ConnectTimeRemoteAddressChecked(t *testing.T) {
	env := startEnv(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("server received a request whose connected address was special-use")
	}))
	env.dial.forceRemote = net.ParseIP("127.0.0.1")

	_, err := env.client.Fetch(context.Background(), env.docURL())
	if !errors.Is(err, ErrSpecialUse) {
		t.Fatalf("err = %v, want ErrSpecialUse", err)
	}
}

func TestFetch09DoesNotFetchURLsInsideDocument(t *testing.T) {
	var logoHits atomic.Int32
	doc := `{"client_id":"https://client.example.com/client.json","logo_uri":"https://logo.example.com/l.png"}`
	env := startEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, doc)
	}))
	logo := env.startExtra(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		logoHits.Add(1)
	}))
	_, logoPort, err := net.SplitHostPort(logo.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	env.resolver.set("logo.example.com", publicV4)
	env.dial.byPort[logoPort] = logo.Listener.Addr().String()

	got, err := env.client.Fetch(context.Background(), env.docURL())
	if err != nil {
		t.Fatal(err)
	}
	if string(got.Body) != doc {
		t.Fatalf("body = %s", got.Body)
	}
	if logoHits.Load() != 0 {
		t.Fatalf("logo host received %d requests", logoHits.Load())
	}
	if env.resolver.lookedUp("logo.example.com") {
		t.Fatal("logo host was resolved")
	}
}

func TestFetch10PackageDoesNotServeHTTP(t *testing.T) {
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		text := string(src)
		for _, needle := range []string{"ListenAndServe", "http.Handle", "http.HandleFunc", "ServeMux"} {
			if strings.Contains(text, needle) {
				t.Errorf("%s contains %s", name, needle)
			}
		}
	}
}

func TestFetchDoesNotRetry(t *testing.T) {
	var hits atomic.Int32
	env := startEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		if n == 1 {
			http.Error(w, "no", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{}`)
	}))
	_, err := env.client.Fetch(context.Background(), env.docURL())
	if !errors.Is(err, ErrStatus) {
		t.Fatalf("err = %v, want ErrStatus", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("hits = %d, want 1", hits.Load())
	}
}

func TestFetchLiteralSpecialUseHost(t *testing.T) {
	env := startEnv(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("server received a request for a literal special-use host")
	}))
	_, err := env.client.Fetch(context.Background(), fmt.Sprintf("https://127.0.0.1:%s/client.json", env.port))
	if !errors.Is(err, ErrSpecialUse) {
		t.Fatalf("err = %v, want ErrSpecialUse", err)
	}
	if env.dials.Load() != 0 {
		t.Fatal("dialer was called for a literal loopback host")
	}
}

func TestConcurrentFetchesAreIndependent(t *testing.T) {
	env := startEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Path", r.URL.Path)
		_, _ = io.WriteString(w, r.URL.Path)
	}))

	var wg sync.WaitGroup
	errc := make(chan error, 2)
	for _, path := range []string{"/one.json", "/two.json"} {
		wg.Add(1)
		go func(path string) {
			defer wg.Done()
			got, err := env.client.Fetch(context.Background(), env.urlFor(path))
			if err != nil {
				errc <- err
				return
			}
			if string(got.Body) != path {
				errc <- fmt.Errorf("body = %s, want %s", got.Body, path)
			}
		}(path)
	}
	wg.Wait()
	close(errc)
	for err := range errc {
		t.Fatal(err)
	}
}

type testEnv struct {
	t        *testing.T
	client   *Client
	resolver *scriptResolver
	dial     *rewriteDialer
	server   *httptest.Server
	requests *atomic.Int32
	lookups  *atomic.Int32
	dials    *atomic.Int32
	port     string
	roots    *x509.CertPool
	cert     tls.Certificate
}

func (e *testEnv) docURL() string {
	return e.urlFor(docPath)
}

func (e *testEnv) urlFor(path string) string {
	return "https://" + net.JoinHostPort(docHost, e.port) + path
}

func startEnv(t *testing.T, handler http.Handler) *testEnv {
	t.Helper()
	var requests atomic.Int32
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		handler.ServeHTTP(w, r)
	})
	cert, roots := mustCert(t, docHost, "other.example.com", "logo.example.com")
	srv := startTLSServerWithCert(t, wrapped, cert)
	t.Cleanup(srv.Close)

	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	var lookups, dials atomic.Int32
	resolver := newScriptResolver(&lookups)
	resolver.set(docHost, publicV4)
	dial := &rewriteDialer{
		byPort: map[string]string{port: srv.Listener.Addr().String()},
		dials:  &dials,
	}
	client := New()
	client.resolver = resolver
	client.dial = dial.DialContext
	client.tlsConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}

	return &testEnv{
		t:        t,
		client:   client,
		resolver: resolver,
		dial:     dial,
		server:   srv,
		requests: &requests,
		lookups:  &lookups,
		dials:    &dials,
		port:     port,
		roots:    roots,
		cert:     cert,
	}
}

func (e *testEnv) startExtra(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	srv := startTLSServerWithCert(t, handler, e.cert)
	t.Cleanup(srv.Close)
	return srv
}

func startTLSServerWithCert(t *testing.T, handler http.Handler, cert tls.Certificate) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	return srv
}

func mustCert(t *testing.T, dnsNames ...string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "fetch-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(leafPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return cert, pool
}

type scriptResolver struct {
	mu      sync.Mutex
	answers map[string][][]net.IPAddr
	seen    map[string]int
	lookups *atomic.Int32
}

func newScriptResolver(lookups *atomic.Int32) *scriptResolver {
	return &scriptResolver{
		answers: make(map[string][][]net.IPAddr),
		seen:    make(map[string]int),
		lookups: lookups,
	}
}

func (r *scriptResolver) set(host, ip string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.answers[host] = [][]net.IPAddr{{{IP: net.ParseIP(ip)}}}
}

func (r *scriptResolver) script(host string, answers ...[]string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var seq [][]net.IPAddr
	for _, answer := range answers {
		var ips []net.IPAddr
		for _, raw := range answer {
			ips = append(ips, net.IPAddr{IP: net.ParseIP(raw)})
		}
		seq = append(seq, ips)
	}
	r.answers[host] = seq
}

func (r *scriptResolver) lookedUp(host string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.seen[host] > 0
}

func (r *scriptResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	r.lookups.Add(1)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seen[host]++
	seq := r.answers[host]
	if len(seq) == 0 {
		return nil, fmt.Errorf("no address for %s", host)
	}
	ans := seq[0]
	if len(seq) > 1 {
		r.answers[host] = seq[1:]
	}
	out := make([]net.IPAddr, len(ans))
	copy(out, ans)
	return out, nil
}

type rewriteDialer struct {
	byPort      map[string]string
	dials       *atomic.Int32
	forceRemote net.IP
}

func (d *rewriteDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d.dials.Add(1)
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	target := d.byPort[port]
	if target == "" {
		return nil, fmt.Errorf("no local target for %s", address)
	}
	var nd net.Dialer
	conn, err := nd.DialContext(ctx, "tcp", target)
	if err != nil {
		return nil, err
	}
	remoteIP := net.ParseIP(host)
	if d.forceRemote != nil {
		remoteIP = d.forceRemote
	}
	if remoteIP == nil {
		remoteIP = net.ParseIP(publicV4)
	}
	p := 0
	_, _ = fmt.Sscanf(port, "%d", &p)
	return &addrConn{Conn: conn, remote: &net.TCPAddr{IP: remoteIP, Port: p}}, nil
}

type addrConn struct {
	net.Conn
	remote net.Addr
}

func (c *addrConn) RemoteAddr() net.Addr {
	return c.remote
}
