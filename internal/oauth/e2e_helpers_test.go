package oauth_test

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
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/izmno/poorter/internal/clients"
	"github.com/izmno/poorter/internal/connectors"
	"github.com/izmno/poorter/internal/consent"
	"github.com/izmno/poorter/internal/fetch"
	"github.com/izmno/poorter/internal/keys"
	poauth "github.com/izmno/poorter/internal/oauth"
	poidc "github.com/izmno/poorter/internal/oidc"
	"github.com/izmno/poorter/internal/store"
	"golang.org/x/oauth2"

	_ "github.com/go-mysql-org/go-mysql/driver"
	_ "modernc.org/sqlite"
)

const (
	e2eClientID     = "web-app"
	e2eRedirectURI  = "https://app.example.com/callback"
	e2eResource     = "https://mcp.example.com/mcp"
	e2eAudience     = "https://api.example.com"
	e2eUpstreamHost = "idp.example.com"
	e2ePublicV4     = "1.1.1.1"
	e2eMaxRedirects = 8
)

type e2eEnv struct {
	issuer string
	server *httptest.Server
	up     *e2eUpstream
	client *http.Client
}

type e2eUpstream struct {
	server       *httptest.Server
	issuer       string
	clientID     string
	clientSecret string
	subject      string
	key          *rsa.PrivateKey
	kid          string
	ca           *x509.Certificate
	port         string

	mu    sync.Mutex
	codes map[string]e2eIssuedCode
}

type e2eIssuedCode struct {
	challenge string
	nonce     string
}

type e2eTokens struct {
	AccessToken  string
	RefreshToken string
	IDToken      string
	TokenType    string
	raw          *oauth2.Token
}

type relyingParty struct {
	t        *testing.T
	env      *e2eEnv
	clientID string
	redirect string
	resource string
}

func startE2E(t *testing.T, driver string) *e2eEnv {
	t.Helper()
	up, fetcher := startE2EUpstream(t)
	st := migratedE2EStore(t, driver)
	master := e2eMasterKey()
	if _, _, err := keys.Generate(context.Background(), st, master, "rs256"); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewUnstartedServer(nil)
	issuer := "https://" + srv.Listener.Addr().String()
	handler := e2eProtocolHandler(t, issuer, st, master, up, fetcher)
	srv.Config.Handler = handler
	srv.StartTLS()
	t.Cleanup(srv.Close)

	env := &e2eEnv{issuer: issuer, server: srv, up: up}
	env.client = env.browserClient(t)
	return env
}

func e2eProtocolHandler(t *testing.T, issuer string, st *store.SQLStore, master []byte, up *e2eUpstream, fetcher connectors.Fetcher) http.Handler {
	t.Helper()
	reg, err := clients.NewRegistry([]clients.Client{{
		ID:           e2eClientID,
		RedirectURIs: []string{e2eRedirectURI},
	}})
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := clients.NewResolver(clients.ResolverOptions{Static: reg})
	if err != nil {
		t.Fatal(err)
	}
	oidcHandler := poidc.New(poidc.Options{
		Issuer:           issuer,
		Audience:         e2eAudience,
		AllowedAudiences: []string{e2eResource},
		Keys:             st,
		Tokens:           st,
		Users:            e2eUserProfiles{db: st},
	})
	consentHandler := consent.New(consent.Options{
		Issuer:   issuer,
		Requests: st,
		Sessions: st,
		Users:    st,
		Clients:  resolver,
	})
	conn, err := connectors.New(connectors.Options{
		Issuer: issuer,
		Connectors: []connectors.Config{{
			Name:         "corp",
			Type:         "oidc",
			Issuer:       up.issuer,
			ClientID:     up.clientID,
			ClientSecret: up.clientSecret,
			Scopes:       []string{"openid", "profile", "email"},
		}},
		States:       st,
		Accounts:     st,
		Sessions:     st,
		SignupPolicy: "open",
		Fetch:        fetcher,
	})
	if err != nil {
		t.Fatal(err)
	}
	oauthHandler := poauth.New(poauth.Options{
		Issuer:             issuer,
		Audience:           e2eAudience,
		AllowedResources:   []string{e2eResource},
		Clients:            resolver,
		Codes:              st,
		Tokens:             st,
		Users:              st,
		IssueGuard:         st,
		Keys:               st,
		Signer:             keys.NewSigner(st, master),
		Refresh:            st,
		Sessions:           st,
		BeginSignIn:        conn.BeginSignIn,
		StartConsent:       consentHandler.StartConsent,
		AuthorizeRateLimit: 10000,
	})
	consentHandler.SetFinisher(oauthHandler)
	conn.SetCompleter(oauthHandler)
	if err := oidcHandler.Register(poidc.Endpoint{
		Kind:          poidc.Authorization,
		Path:          "/authorize",
		Handler:       oauthHandler,
		ResponseTypes: []string{"code"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := oidcHandler.Register(poidc.Endpoint{
		Kind:        poidc.Token,
		Path:        "/token",
		Handler:     oauthHandler,
		GrantTypes:  []string{"authorization_code", "refresh_token"},
		AuthMethods: []string{"none", "client_secret_basic", "client_secret_post"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := oidcHandler.Register(poidc.Endpoint{
		Kind:    poidc.Revocation,
		Path:    "/revoke",
		Handler: oauthHandler,
	}); err != nil {
		t.Fatal(err)
	}
	if err := oidcHandler.Register(poidc.Endpoint{
		Kind:    poidc.Userinfo,
		Path:    "/userinfo",
		Handler: oidcHandler.UserinfoHandler(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := oidcHandler.Register(poidc.Endpoint{
		Kind:    poidc.EndSession,
		Path:    "/logout",
		Handler: oauthHandler,
	}); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("/consent", consentHandler)
	mux.Handle("/callback/", conn)
	mux.Handle("/", oidcHandler)
	return mux
}

type e2eUserProfiles struct {
	db *store.SQLStore
}

func (u e2eUserProfiles) LookupUser(ctx context.Context, sub string) (poidc.UserProfile, error) {
	claims, err := u.db.LookupUserClaims(ctx, sub)
	if err != nil {
		return poidc.UserProfile{}, err
	}
	return poidc.UserProfile{
		Name:          claims.Name,
		Email:         claims.Email,
		EmailVerified: claims.EmailVerified,
	}, nil
}

func (e *e2eEnv) browserClient(t *testing.T) *http.Client {
	t.Helper()
	base := e.server.Client()
	transport, ok := base.Transport.(*http.Transport)
	if !ok {
		t.Fatal("httptest client transport is not *http.Transport")
	}
	cloned := transport.Clone()
	roots := x509.NewCertPool()
	if cloned.TLSClientConfig != nil && cloned.TLSClientConfig.RootCAs != nil {
		roots = cloned.TLSClientConfig.RootCAs.Clone()
	} else if cert := e.server.Certificate(); cert != nil {
		roots.AddCert(cert)
	}
	roots.AddCert(e.up.ca)
	if cloned.TLSClientConfig == nil {
		cloned.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	cloned.TLSClientConfig.RootCAs = roots
	cloned.DialContext = e2eDialer{upstreamPort: e.up.port, upstreamAddr: e.up.server.Listener.Addr().String()}.DialContext
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{
		Transport: cloned,
		Jar:       jar,
		Timeout:   10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func newRelyingParty(t *testing.T, env *e2eEnv) *relyingParty {
	t.Helper()
	return &relyingParty{
		t:        t,
		env:      env,
		clientID: e2eClientID,
		redirect: e2eRedirectURI,
		resource: e2eResource,
	}
}

func (rp *relyingParty) ctx() context.Context {
	return oidc.ClientContext(context.Background(), rp.env.client)
}

func (rp *relyingParty) provider() *oidc.Provider {
	rp.t.Helper()
	provider, err := oidc.NewProvider(rp.ctx(), rp.env.issuer)
	if err != nil {
		rp.t.Fatalf("oidc discovery: %v", err)
	}
	return provider
}

func (rp *relyingParty) oauth2Config(provider *oidc.Provider) oauth2.Config {
	endpoint := provider.Endpoint()
	endpoint.AuthStyle = oauth2.AuthStyleInParams
	return oauth2.Config{
		ClientID:    rp.clientID,
		RedirectURL: rp.redirect,
		Endpoint:    endpoint,
		Scopes:      []string{oidc.ScopeOpenID, oidc.ScopeProfile, oidc.ScopeEmail, oidc.ScopeOfflineAccess},
	}
}

func (rp *relyingParty) signIn() (e2eTokens, string) {
	rp.t.Helper()
	provider := rp.provider()
	cfg := rp.oauth2Config(provider)
	verifier := oauth2.GenerateVerifier()
	state := e2eRandomURL(rp.t, 16)
	nonce := e2eRandomURL(rp.t, 16)
	authURL := cfg.AuthCodeURL(state,
		oidc.Nonce(nonce),
		oauth2.S256ChallengeOption(verifier),
		oauth2.SetAuthURLParam("resource", rp.resource),
	)

	callback := rp.followToRedirectURI(authURL)
	if callback.Query().Get("error") != "" {
		rp.t.Fatalf("authorization error = %q", callback.Query().Get("error"))
	}
	if callback.Query().Get("state") != state {
		rp.t.Fatal("authorization state mismatch")
	}
	if callback.Query().Get("iss") != rp.env.issuer {
		rp.t.Fatal("authorization iss mismatch")
	}
	code := callback.Query().Get("code")
	if code == "" {
		rp.t.Fatal("authorization response is missing a code")
	}

	tok, err := cfg.Exchange(rp.ctx(), code,
		oauth2.VerifierOption(verifier),
		oauth2.SetAuthURLParam("resource", rp.resource),
	)
	if err != nil {
		rp.t.Fatalf("token exchange: %v", err)
	}
	tokens := tokensFromOAuth2(rp.t, tok)
	if tokens.AccessToken == "" || tokens.IDToken == "" || tokens.RefreshToken == "" {
		rp.t.Fatal("token response is missing access, id, or refresh token")
	}
	return tokens, nonce
}

func tokensFromOAuth2(t *testing.T, tok *oauth2.Token) e2eTokens {
	t.Helper()
	rawID, _ := tok.Extra("id_token").(string)
	return e2eTokens{
		AccessToken:  tok.AccessToken,
		RefreshToken: tok.RefreshToken,
		IDToken:      rawID,
		TokenType:    tok.TokenType,
		raw:          tok,
	}
}

func (rp *relyingParty) followToRedirectURI(start string) *url.URL {
	rp.t.Helper()
	current := start
	for hop := 0; hop < e2eMaxRedirects; hop++ {
		req, err := http.NewRequest(http.MethodGet, current, nil)
		if err != nil {
			rp.t.Fatal(err)
		}
		resp, err := rp.env.client.Do(req)
		if err != nil {
			rp.t.Fatalf("GET %s: %v", req.URL.Path, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusFound && resp.StatusCode != http.StatusSeeOther {
			rp.t.Fatalf("GET %s status = %d", req.URL.Path, resp.StatusCode)
		}
		loc := resp.Header.Get("Location")
		if loc == "" {
			rp.t.Fatalf("GET %s missing Location", req.URL.Path)
		}
		next, err := req.URL.Parse(loc)
		if err != nil {
			rp.t.Fatal(err)
		}
		if strings.HasPrefix(next.String(), rp.redirect) {
			return next
		}
		current = next.String()
	}
	rp.t.Fatal("authorization redirect loop exceeded")
	return nil
}

func (rp *relyingParty) verifyIDToken(raw, accessToken, nonce string) *oidc.IDToken {
	rp.t.Helper()
	idToken, err := rp.verifyIDTokenErr(raw, accessToken, nonce, rp.clientID, rp.env.issuer, nil)
	if err != nil {
		rp.t.Fatalf("id token verification failed: %v", err)
	}
	return idToken
}

func (rp *relyingParty) verifyIDTokenErr(raw, accessToken, nonce, clientID, issuer string, now func() time.Time) (*oidc.IDToken, error) {
	rp.t.Helper()
	provider := rp.provider()
	cfg := &oidc.Config{ClientID: clientID, Now: now}
	var verifier *oidc.IDTokenVerifier
	if issuer == rp.env.issuer {
		verifier = provider.Verifier(cfg)
	} else {
		var meta struct {
			JWKSURI string `json:"jwks_uri"`
		}
		if err := provider.Claims(&meta); err != nil {
			return nil, err
		}
		verifier = oidc.NewVerifier(issuer, oidc.NewRemoteKeySet(rp.ctx(), meta.JWKSURI), cfg)
	}
	idToken, err := verifier.Verify(rp.ctx(), raw)
	if err != nil {
		return nil, err
	}
	if nonce == "" || idToken.Nonce != nonce {
		return nil, fmt.Errorf("id token nonce check failed")
	}
	if idToken.AccessTokenHash == "" {
		return nil, fmt.Errorf("id token is missing at_hash")
	}
	if err := idToken.VerifyAccessToken(accessToken); err != nil {
		return nil, err
	}
	return idToken, nil
}

func (rp *relyingParty) refresh(tokens e2eTokens) e2eTokens {
	rp.t.Helper()
	tok, err := rp.refreshErr(tokens)
	if err != nil {
		rp.t.Fatalf("refresh: %v", err)
	}
	return tokensFromOAuth2(rp.t, tok)
}

func (rp *relyingParty) refreshErr(tokens e2eTokens) (*oauth2.Token, error) {
	rp.t.Helper()
	provider := rp.provider()
	cfg := rp.oauth2Config(provider)
	current := tokens.raw
	if current == nil {
		current = &oauth2.Token{
			AccessToken:  tokens.AccessToken,
			RefreshToken: tokens.RefreshToken,
			TokenType:    tokens.TokenType,
		}
	}
	forced := *current
	forced.Expiry = time.Now().Add(-time.Second)
	return cfg.TokenSource(rp.ctx(), &forced).Token()
}

func (rp *relyingParty) refreshStatus(tokens e2eTokens) (int, string) {
	rp.t.Helper()
	_, err := rp.refreshErr(tokens)
	if err == nil {
		rp.t.Fatal("refresh succeeded, want invalid_grant")
	}
	var retrieve *oauth2.RetrieveError
	if !errors.As(err, &retrieve) || retrieve.Response == nil {
		rp.t.Fatalf("refresh error: %v", err)
	}
	return retrieve.Response.StatusCode, retrieve.ErrorCode
}

func (rp *relyingParty) userinfo(accessToken string) (int, string) {
	rp.t.Helper()
	provider := rp.provider()
	info, err := provider.UserInfo(rp.ctx(), oauth2.StaticTokenSource(&oauth2.Token{
		AccessToken: accessToken,
		TokenType:   "Bearer",
	}))
	if err != nil {
		rp.t.Fatalf("userinfo: %v", err)
	}
	return http.StatusOK, info.Subject
}

func (rp *relyingParty) revoke(token string) int {
	rp.t.Helper()
	provider := rp.provider()
	var meta struct {
		RevocationEndpoint string `json:"revocation_endpoint"`
	}
	if err := provider.Claims(&meta); err != nil {
		rp.t.Fatal(err)
	}
	if meta.RevocationEndpoint == "" {
		rp.t.Fatal("discovery document is missing revocation_endpoint")
	}
	form := url.Values{
		"token":           {token},
		"client_id":       {rp.clientID},
		"token_type_hint": {"refresh_token"},
	}
	req, err := http.NewRequest(http.MethodPost, meta.RevocationEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		rp.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := rp.env.client.Do(req)
	if err != nil {
		rp.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

func tamperE2ESignature(raw string) string {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 || parts[2] == "" {
		return raw + "x"
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) == 0 {
		return parts[0] + "." + parts[1] + ".AAAA"
	}
	sig[0] ^= 0xff
	return parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func startE2EUpstream(t *testing.T) (*e2eUpstream, *fetch.Client) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	up := &e2eUpstream{
		clientID:     "poorter",
		clientSecret: "upstream-secret-value",
		subject:      "u-123",
		key:          key,
		kid:          "up-1",
		codes:        map[string]e2eIssuedCode{},
	}
	cert, roots, ca := e2eMustCert(t, e2eUpstreamHost)
	up.ca = ca
	srv := httptest.NewUnstartedServer(http.HandlerFunc(up.serve))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	up.server = srv
	up.port = port
	up.issuer = "https://" + net.JoinHostPort(e2eUpstreamHost, port)

	resolver := e2eScriptResolver{host: map[string]string{e2eUpstreamHost: e2ePublicV4}}
	dial := e2eRewriteDialer{byPort: map[string]string{port: srv.Listener.Addr().String()}}
	client := fetch.NewWithOptions(fetch.Options{
		Resolver:  resolver,
		Dial:      dial.DialContext,
		TLSConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
	})
	return up, client
}

func (u *e2eUpstream) serve(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		e2eWriteJSON(w, map[string]any{
			"issuer":                 u.issuer,
			"authorization_endpoint": u.issuer + "/authorize",
			"token_endpoint":         u.issuer + "/token",
			"jwks_uri":               u.issuer + "/jwks",
		})
	case "/jwks":
		e2eWriteJSON(w, map[string]any{"keys": []any{e2eRSAJWK(u.key.PublicKey, u.kid)}})
	case "/authorize":
		u.serveAuthorize(w, r)
	case "/token":
		u.serveToken(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (u *e2eUpstream) serveAuthorize(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	redirectURI := query.Get("redirect_uri")
	if query.Get("response_type") != "code" || query.Get("client_id") != u.clientID || redirectURI == "" {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if query.Get("code_challenge_method") != "S256" || query.Get("code_challenge") == "" || query.Get("nonce") == "" {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	code := e2eRandomURL(nil, 16)
	u.mu.Lock()
	u.codes[code] = e2eIssuedCode{challenge: query.Get("code_challenge"), nonce: query.Get("nonce")}
	u.mu.Unlock()
	next, err := url.Parse(redirectURI)
	if err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	values := next.Query()
	values.Set("code", code)
	if state := query.Get("state"); state != "" {
		values.Set("state", state)
	}
	next.RawQuery = values.Encode()
	http.Redirect(w, r, next.String(), http.StatusFound)
}

func (u *e2eUpstream) serveToken(w http.ResponseWriter, r *http.Request) {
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
	if ok {
		delete(u.codes, code)
	}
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
	claims := map[string]any{
		"iss":            u.issuer,
		"sub":            u.subject,
		"aud":            u.clientID,
		"exp":            now.Add(5 * time.Minute).Unix(),
		"iat":            now.Unix(),
		"nonce":          issued.nonce,
		"email":          "user@example.com",
		"email_verified": true,
		"name":           "Example User",
	}
	e2eWriteJSON(w, map[string]any{
		"access_token": "upstream-access-token-value",
		"id_token":     e2eSignRS256(u.key, u.kid, claims),
		"token_type":   "Bearer",
	})
}

func e2eWriteJSON(w http.ResponseWriter, body any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(body)
}

func e2eSignRS256(key *rsa.PrivateKey, kid string, claims map[string]any) string {
	header, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": kid, "typ": "JWT"})
	payload, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		panic(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func e2eRSAJWK(pub rsa.PublicKey, kid string) map[string]string {
	return map[string]string{
		"kty": "RSA",
		"kid": kid,
		"alg": "RS256",
		"use": "sig",
		"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	}
}

func e2eMustCert(t *testing.T, dnsName string) (tls.Certificate, *x509.CertPool, *x509.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "e2e-test-ca"},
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
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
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
	return cert, pool, caCert
}

func e2eRandomURL(t *testing.T, n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		if t != nil {
			t.Fatal(err)
		}
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(buf)
}

type e2eScriptResolver struct {
	host map[string]string
}

func (r e2eScriptResolver) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	ip, ok := r.host[host]
	if !ok {
		return nil, fmt.Errorf("no address")
	}
	return []net.IPAddr{{IP: net.ParseIP(ip)}}, nil
}

type e2eRewriteDialer struct {
	byPort map[string]string
}

func (d e2eRewriteDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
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
	return &e2eAddrConn{Conn: conn, remote: &net.TCPAddr{IP: net.ParseIP(e2ePublicV4), Port: p}}, nil
}

type e2eDialer struct {
	upstreamPort string
	upstreamAddr string
}

func (d e2eDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	target := address
	if host == e2eUpstreamHost && port == d.upstreamPort {
		target = d.upstreamAddr
	}
	var nd net.Dialer
	return nd.DialContext(ctx, network, target)
}

type e2eAddrConn struct {
	net.Conn
	remote net.Addr
}

func (c *e2eAddrConn) RemoteAddr() net.Addr { return c.remote }

func migratedE2EStore(t *testing.T, driver string) *store.SQLStore {
	t.Helper()
	dsn := filepath.Join(t.TempDir(), "oauth-e2e.db")
	if driver == store.DriverMySQL {
		dsn = newE2EMySQLDatabase(t)
	}
	st, err := store.Open(context.Background(), driver, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	return st
}

type e2eDSN struct {
	driver string
}

func e2eDSNs(t *testing.T) []e2eDSN {
	t.Helper()
	return []e2eDSN{{driver: store.DriverSQLite}, {driver: store.DriverMySQL}}
}

func newE2EMySQLDatabase(t *testing.T) string {
	t.Helper()
	adminDSN := os.Getenv("POORTER_TEST_MYSQL_DSN")
	if adminDSN == "" {
		adminDSN = "root:poorter@tcp(127.0.0.1:3306)/"
	}
	admin, err := sql.Open("mysql", adminDSN)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := admin.PingContext(ctx); err != nil {
		_ = admin.Close()
		if os.Getenv("CI") != "" {
			t.Fatalf("MySQL is required in CI: %v", err)
		}
		t.Skip("MySQL is not available")
	}
	name := fmt.Sprintf("poorter_oauth_e2e_%d", time.Now().UnixNano())
	if _, err := admin.Exec("CREATE DATABASE `" + name + "`"); err != nil {
		_ = admin.Close()
		t.Fatalf("create database: %v", err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec("DROP DATABASE IF EXISTS `" + name + "`")
		_ = admin.Close()
	})
	if strings.HasSuffix(adminDSN, "/") {
		return adminDSN + name
	}
	return strings.TrimRight(adminDSN, "/") + "/" + name
}

func e2eMasterKey() []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 3)
	}
	return key
}
