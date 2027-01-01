package connectors

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/izmno/poorter/internal/fetch"
)

const (
	testPublicV4 = "1.1.1.1"
	testIDPHost  = "idp.example.com"
)

type fakeUpstream struct {
	t            *testing.T
	server       *httptest.Server
	issuer       string
	clientID     string
	clientSecret string
	subject      string
	key          *rsa.PrivateKey
	kid          string

	mu            sync.Mutex
	discoveryIss  string
	tokenNonce    string
	tokenIss      string
	tokenAud      string
	tokenExp      time.Time
	wrongSig      bool
	issRequired   bool
	multiAud      bool
	tokenAzp      string
	email         string
	emailVerified any
	authTime      any
	codes         map[string]issuedCode
	lastAccess    string
	lastIDToken   string
	lastCode      string
	tokenHits     atomic.Int32
	discoveryHits atomic.Int32
}

type issuedCode struct {
	challenge string
	nonce     string
}

func startFakeUpstream(t *testing.T) (*fakeUpstream, *fetch.Client) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	up := &fakeUpstream{
		t:            t,
		clientID:     "poorter",
		clientSecret: "upstream-secret-value",
		subject:      "u-123",
		key:          key,
		kid:          "up-1",
		codes:        map[string]issuedCode{},
	}
	cert, roots := mustCert(t, testIDPHost, "other.example.com")
	srv := startTLSServerWithCert(t, http.HandlerFunc(up.serve), cert)
	t.Cleanup(srv.Close)
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	up.server = srv
	up.issuer = "https://" + net.JoinHostPort(testIDPHost, port)
	up.discoveryIss = up.issuer

	resolver := newScriptResolver()
	resolver.set(testIDPHost, testPublicV4)
	dial := &rewriteDialer{byPort: map[string]string{port: srv.Listener.Addr().String()}}
	client := fetch.NewWithOptions(fetch.Options{
		Resolver:  resolver,
		Dial:      dial.DialContext,
		TLSConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
	})
	return up, client
}

func (u *fakeUpstream) serve(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		u.discoveryHits.Add(1)
		u.mu.Lock()
		iss := u.discoveryIss
		issRequired := u.issRequired
		u.mu.Unlock()
		doc := map[string]any{
			"issuer":                 iss,
			"authorization_endpoint": u.issuer + "/authorize",
			"token_endpoint":         u.issuer + "/token",
			"jwks_uri":               u.issuer + "/jwks",
		}
		if issRequired {
			doc["authorization_response_iss_parameter_supported"] = true
		}
		writeJSON(w, doc)
	case "/jwks":
		writeJSON(w, map[string]any{"keys": []any{rsaJWK(u.key.PublicKey, u.kid)}})
	case "/token":
		u.tokenHits.Add(1)
		u.serveToken(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (u *fakeUpstream) serveToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	if r.Form.Get("client_id") != u.clientID || r.Form.Get("client_secret") != u.clientSecret {
		http.Error(w, "invalid client", http.StatusUnauthorized)
		return
	}
	code := r.Form.Get("code")
	u.mu.Lock()
	issued, ok := u.codes[code]
	u.mu.Unlock()
	if !ok {
		http.Error(w, "invalid grant", http.StatusBadRequest)
		return
	}
	sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != issued.challenge {
		http.Error(w, "invalid grant", http.StatusBadRequest)
		return
	}
	now := time.Now().UTC()
	nonce := issued.nonce
	iss := u.issuer
	aud := u.clientID
	exp := now.Add(5 * time.Minute)
	u.mu.Lock()
	if u.tokenNonce != "" {
		nonce = u.tokenNonce
	}
	if u.tokenIss != "" {
		iss = u.tokenIss
	}
	if u.tokenAud != "" {
		aud = u.tokenAud
	}
	if !u.tokenExp.IsZero() {
		exp = u.tokenExp
	}
	wrongSig := u.wrongSig
	multiAud := u.multiAud
	azp := u.tokenAzp
	emailVerified := u.emailVerified
	authTime := u.authTime
	email := u.email
	subject := u.subject
	u.mu.Unlock()
	if email == "" {
		email = "user@example.com"
	}

	claims := map[string]any{
		"iss":   iss,
		"sub":   subject,
		"aud":   aud,
		"exp":   exp.Unix(),
		"iat":   now.Unix(),
		"nonce": nonce,
		"email": email,
		"name":  "Example User",
	}
	if multiAud {
		claims["aud"] = []string{aud, "other-audience"}
	}
	if azp != "" {
		claims["azp"] = azp
	}
	if emailVerified != nil {
		claims["email_verified"] = emailVerified
	}
	if authTime != nil {
		claims["auth_time"] = authTime
	}
	idToken := signRS256(u.t, u.key, u.kid, claims)
	if wrongSig {
		idToken = idToken[:len(idToken)-4] + "xxxx"
	}
	access := "upstream-access-token-value"
	u.mu.Lock()
	u.lastAccess = access
	u.lastIDToken = idToken
	u.lastCode = code
	u.mu.Unlock()
	writeJSON(w, map[string]any{
		"access_token": access,
		"id_token":     idToken,
		"token_type":   "Bearer",
	})
}

func (u *fakeUpstream) issueCode(challenge, nonce string) string {
	code := "upstream-code-" + nonce[:8]
	u.mu.Lock()
	u.codes[code] = issuedCode{challenge: challenge, nonce: nonce}
	u.mu.Unlock()
	return code
}

func (u *fakeUpstream) setDiscoveryIssuer(iss string) {
	u.mu.Lock()
	u.discoveryIss = iss
	u.mu.Unlock()
}

func (u *fakeUpstream) setIdentity(subject, email string, verified any) {
	u.mu.Lock()
	u.subject = subject
	u.email = email
	u.emailVerified = verified
	u.mu.Unlock()
}

func writeJSON(w http.ResponseWriter, body any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(body)
}

func signRS256(t *testing.T, key *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	header, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": kid, "typ": "JWT"})
	payload, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func rsaJWK(pub rsa.PublicKey, kid string) map[string]string {
	return map[string]string{
		"kty": "RSA",
		"kid": kid,
		"alg": "RS256",
		"use": "sig",
		"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	}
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
		Subject:               pkix.Name{CommonName: "connectors-test-ca"},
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
	mu   sync.Mutex
	host map[string]string
}

func newScriptResolver() *scriptResolver {
	return &scriptResolver{host: map[string]string{}}
}

func (r *scriptResolver) set(host, ip string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.host[host] = ip
}

func (r *scriptResolver) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ip, ok := r.host[host]
	if !ok {
		return nil, fmt.Errorf("no address")
	}
	return []net.IPAddr{{IP: net.ParseIP(ip)}}, nil
}

type rewriteDialer struct {
	byPort map[string]string
}

func (d *rewriteDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	target, ok := d.byPort[port]
	if !ok {
		return nil, fmt.Errorf("unexpected dial")
	}
	var nd net.Dialer
	conn, err := nd.DialContext(ctx, "tcp", target)
	if err != nil {
		return nil, err
	}
	p := 0
	_, _ = fmt.Sscanf(port, "%d", &p)
	return &addrConn{Conn: conn, remote: &net.TCPAddr{IP: net.ParseIP(testPublicV4), Port: p}}, nil
}

type addrConn struct {
	net.Conn
	remote net.Addr
}

func (c *addrConn) RemoteAddr() net.Addr { return c.remote }

func parseQuery(t *testing.T, raw string) url.Values {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u.Query()
}
