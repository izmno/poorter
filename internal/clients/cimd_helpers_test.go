package clients

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/izmno/poorter/internal/fetch"
)

const (
	testPublicV4 = "1.1.1.1"
	testDocHost  = "client.example.com"
)

type frozenClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *frozenClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *frozenClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type cimdEnv struct {
	t        *testing.T
	fetcher  *fetch.Client
	resolver *scriptResolver
	dial     *rewriteDialer
	server   *httptest.Server
	requests *atomic.Int32
	lookups  *atomic.Int32
	dials    *atomic.Int32
	port     string
	roots    *x509.CertPool
	cert     tls.Certificate
	clock    *frozenClock
	handler  *docHandler
}

type docHandler struct {
	mu     sync.Mutex
	status int
	body   string
	header http.Header
	delay  time.Duration
	hits   atomic.Int32
	byPath map[string]string
	maxAge string
}

func (h *docHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.hits.Add(1)
	h.mu.Lock()
	status := h.status
	body := h.body
	header := h.header.Clone()
	delay := h.delay
	if h.byPath != nil {
		if alt, ok := h.byPath[r.URL.Path]; ok {
			body = alt
		}
	}
	maxAge := h.maxAge
	h.mu.Unlock()
	if delay > 0 {
		time.Sleep(delay)
	}
	if header == nil {
		header = make(http.Header)
	}
	for k, vs := range header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	if maxAge != "" {
		w.Header().Set("Cache-Control", "max-age="+maxAge)
	}
	if status == 0 {
		status = http.StatusOK
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

func (h *docHandler) setBody(body string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.body = body
	h.status = http.StatusOK
}

func (h *docHandler) setStatus(status int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.status = status
}

func startCIMDEnv(t *testing.T) *cimdEnv {
	t.Helper()
	handler := &docHandler{status: http.StatusOK, header: make(http.Header)}
	var requests atomic.Int32
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		handler.ServeHTTP(w, r)
	})
	cert, roots := mustCert(t, testDocHost, "other.example.com", "logo.example.com", "evil.example.net", "client.example.org", "evilexample.com", "example.com.evil.test")
	srv := startTLSServerWithCert(t, wrapped, cert)
	t.Cleanup(srv.Close)

	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	var lookups, dials atomic.Int32
	resolver := newScriptResolver(&lookups)
	resolver.set(testDocHost, testPublicV4)
	dial := &rewriteDialer{
		byPort: map[string]string{port: srv.Listener.Addr().String()},
		dials:  &dials,
	}
	client := fetch.NewWithOptions(fetch.Options{
		Resolver:  resolver,
		Dial:      dial.DialContext,
		TLSConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
	})
	return &cimdEnv{
		t:        t,
		fetcher:  client,
		resolver: resolver,
		dial:     dial,
		server:   srv,
		requests: &requests,
		lookups:  &lookups,
		dials:    &dials,
		port:     port,
		roots:    roots,
		cert:     cert,
		clock:    &frozenClock{now: time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)},
		handler:  handler,
	}
}

func (e *cimdEnv) docURL(path string) string {
	if path == "" {
		path = "/oauth.json"
	}
	return "https://" + net.JoinHostPort(testDocHost, e.port) + path
}

func (e *cimdEnv) hostURL(host, path string) string {
	return "https://" + net.JoinHostPort(host, e.port) + path
}

func (e *cimdEnv) validDoc(clientID string, redirects ...string) string {
	if len(redirects) == 0 {
		redirects = []string{"https://client.example.com/cb"}
	}
	doc := map[string]any{
		"client_id":                  clientID,
		"redirect_uris":              redirects,
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": "none",
		"client_name":                "Example Client",
	}
	b, err := json.Marshal(doc)
	if err != nil {
		e.t.Fatal(err)
	}
	return string(b)
}

func (e *cimdEnv) resolverFor(policy Policy) *Resolver {
	e.t.Helper()
	res, err := NewResolver(ResolverOptions{
		Policy:  policy,
		Fetcher: e.fetcher,
		Clock:   e.clock,
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return res
}

func (e *cimdEnv) startExtra(t *testing.T, handler http.Handler) *httptest.Server {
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
		Subject:               pkix.Name{CommonName: "clients-test-ca"},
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
	answers map[string][]net.IPAddr
	seen    map[string]int
	lookups *atomic.Int32
}

func newScriptResolver(lookups *atomic.Int32) *scriptResolver {
	return &scriptResolver{
		answers: make(map[string][]net.IPAddr),
		seen:    make(map[string]int),
		lookups: lookups,
	}
}

func (r *scriptResolver) set(host, ip string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.answers[host] = []net.IPAddr{{IP: net.ParseIP(ip)}}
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
	ans := r.answers[host]
	if len(ans) == 0 {
		return nil, fmt.Errorf("no address for %s", host)
	}
	out := make([]net.IPAddr, len(ans))
	copy(out, ans)
	return out, nil
}

type rewriteDialer struct {
	byPort map[string]string
	dials  *atomic.Int32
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
	if remoteIP == nil {
		remoteIP = net.ParseIP(testPublicV4)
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
