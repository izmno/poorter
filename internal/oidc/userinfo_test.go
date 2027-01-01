package oidc

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/izmno/poorter/internal/keys"
	"github.com/izmno/poorter/internal/store"
)

const (
	testAudience = "https://api.example.com"
	testSubject  = "0b7e8f2a-3c1d-4e5f-9a0b-1c2d3e4f5a6b"
	testUserName = "Alex Example"
	testEmail    = "user@example.com"
)

func TestUI01SubAlwaysReturned(t *testing.T) {
	env := newUserinfoEnv(t, store.DriverSQLite, "rs256")
	token := env.issue(t, tokenSpec{Scope: "openid", Sub: testSubject})
	rec := env.get(t, token)
	assertUserinfoOK(t, rec)
	body := decodeUserinfo(t, rec)
	if body["sub"] != testSubject {
		t.Fatalf("sub = %v", body["sub"])
	}
}

func TestUI02NameWithProfile(t *testing.T) {
	env := newUserinfoEnv(t, store.DriverSQLite, "rs256")
	token := env.issue(t, tokenSpec{Scope: "openid profile", Sub: testSubject})
	rec := env.get(t, token)
	assertUserinfoOK(t, rec)
	body := decodeUserinfo(t, rec)
	if body["name"] != testUserName {
		t.Fatalf("name = %v", body["name"])
	}
}

func TestUI03EmailClaimsWithEmailScope(t *testing.T) {
	env := newUserinfoEnv(t, store.DriverSQLite, "rs256")
	token := env.issue(t, tokenSpec{Scope: "openid email", Sub: testSubject})
	rec := env.get(t, token)
	assertUserinfoOK(t, rec)
	body := decodeUserinfo(t, rec)
	if body["email"] != testEmail {
		t.Fatalf("email = %v", body["email"])
	}
	if body["email_verified"] != true {
		t.Fatalf("email_verified = %v", body["email_verified"])
	}
}

func TestUI04ClaimsLimitedByScope(t *testing.T) {
	env := newUserinfoEnv(t, store.DriverSQLite, "rs256")
	token := env.issue(t, tokenSpec{Scope: "openid", Sub: testSubject})
	rec := env.get(t, token)
	assertUserinfoOK(t, rec)
	body := decodeUserinfo(t, rec)
	if body["sub"] != testSubject {
		t.Fatalf("sub = %v", body["sub"])
	}
	for _, claim := range []string{"name", "email", "email_verified"} {
		if _, ok := body[claim]; ok {
			t.Fatalf("openid-only body included %s", claim)
		}
	}

	profile := env.issue(t, tokenSpec{Scope: "openid profile", Sub: testSubject})
	profileBody := decodeUserinfo(t, env.get(t, profile))
	if _, ok := profileBody["email"]; ok {
		t.Fatal("profile scope returned email")
	}
	if _, ok := profileBody["email_verified"]; ok {
		t.Fatal("profile scope returned email_verified")
	}

	email := env.issue(t, tokenSpec{Scope: "openid email", Sub: testSubject})
	emailBody := decodeUserinfo(t, env.get(t, email))
	if _, ok := emailBody["name"]; ok {
		t.Fatal("email scope returned name")
	}
}

func TestUI05MissingToken(t *testing.T) {
	env := newUserinfoEnv(t, store.DriverSQLite, "rs256")
	rec := httptest.NewRecorder()
	env.handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/userinfo", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d", rec.Code)
	}
	if got := rec.Header().Get("WWW-Authenticate"); !strings.HasPrefix(got, "Bearer") {
		t.Fatalf("WWW-Authenticate = %q", got)
	}
	assertNoStore(t, rec)
	assertBodyHasNoToken(t, rec, "")
}

func TestUI06ExpiredRevokedOrWronglySignedToken(t *testing.T) {
	t.Run(store.DriverSQLite, func(t *testing.T) {
		runUI06(t, store.DriverSQLite, filepath.Join(t.TempDir(), "userinfo.db"))
	})
	t.Run(store.DriverMySQL, func(t *testing.T) {
		runUI06(t, store.DriverMySQL, newOIDCMySQLDatabase(t))
	})
}

func runUI06(t *testing.T, driver, dsn string) {
	t.Helper()
	env := newUserinfoEnvAt(t, driver, dsn, "rs256")
	now := env.now

	expired := env.issue(t, tokenSpec{
		Scope: "openid",
		Sub:   testSubject,
		Exp:   now.Add(-time.Second),
	})
	assertInvalidToken(t, env.get(t, expired), expired)

	revoked := env.issue(t, tokenSpec{Scope: "openid", Sub: testSubject})
	if err := env.store.RevokeAccessTokensForCode(context.Background(), env.lastCodeHash, now); err != nil {
		t.Fatal(err)
	}
	assertInvalidToken(t, env.get(t, revoked), revoked)

	unknown := env.signWithForeignKey(t, tokenSpec{Scope: "openid", Sub: testSubject})
	assertInvalidToken(t, env.get(t, unknown), unknown)

	valid := env.issue(t, tokenSpec{Scope: "openid", Sub: testSubject})
	tampered := tamperSignature(valid)
	assertInvalidToken(t, env.get(t, tampered), tampered)

	idToken := env.issueTyped(t, "JWT", tokenSpec{Scope: "openid", Sub: testSubject})
	assertInvalidToken(t, env.get(t, idToken), idToken)
}

func TestUI06IssuerAlgAndAudience(t *testing.T) {
	env := newUserinfoEnv(t, store.DriverSQLite, "rs256")

	wrongIss := env.issue(t, tokenSpec{Scope: "openid", Sub: testSubject, Iss: "https://other.example.com"})
	assertInvalidToken(t, env.get(t, wrongIss), wrongIss)

	none := env.unsignedNone(t, tokenSpec{Scope: "openid", Sub: testSubject})
	assertInvalidToken(t, env.get(t, none), none)

	mismatch := env.issueWithHeaderAlg(t, "ES256", tokenSpec{Scope: "openid", Sub: testSubject})
	assertInvalidToken(t, env.get(t, mismatch), mismatch)

	wrongAud := env.issue(t, tokenSpec{Scope: "openid", Sub: testSubject, Aud: "https://other-api.example.com"})
	assertInvalidToken(t, env.get(t, wrongAud), wrongAud)
}

func TestUI07TokenInQueryOrFormRefused(t *testing.T) {
	env := newUserinfoEnv(t, store.DriverSQLite, "rs256")
	token := env.issue(t, tokenSpec{Scope: "openid", Sub: testSubject})

	query := httptest.NewRecorder()
	env.handler.ServeHTTP(query, httptest.NewRequest(http.MethodGet, "/userinfo?access_token="+url.QueryEscape(token), nil))
	if query.Code != http.StatusUnauthorized {
		t.Fatalf("query token status = %d", query.Code)
	}
	assertNoStore(t, query)
	assertBodyHasNoToken(t, query, token)

	form := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/userinfo", strings.NewReader(url.Values{"access_token": {token}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	env.handler.ServeHTTP(form, req)
	if form.Code != http.StatusUnauthorized {
		t.Fatalf("form token status = %d", form.Code)
	}
	assertNoStore(t, form)
	assertBodyHasNoToken(t, form, token)

	post := httptest.NewRecorder()
	postReq := httptest.NewRequest(http.MethodPost, "/userinfo", nil)
	postReq.Header.Set("Authorization", "Bearer "+token)
	env.handler.ServeHTTP(post, postReq)
	assertUserinfoOK(t, post)
}

func TestUI08NoStoreAndDiscovery(t *testing.T) {
	env := newUserinfoEnv(t, store.DriverSQLite, "rs256")
	unregistered := New(Options{Issuer: testIssuer, Keys: env.store, Tokens: env.store, Audience: testAudience})
	before := fetchJSON(t, unregistered, discoveryPath)
	if _, ok := before["userinfo_endpoint"]; ok {
		t.Fatal("discovery listed userinfo_endpoint before registration")
	}
	token := env.issue(t, tokenSpec{Scope: "openid", Sub: testSubject})
	ok := env.get(t, token)
	assertUserinfoOK(t, ok)
	assertNoStore(t, ok)

	missing := httptest.NewRecorder()
	env.handler.ServeHTTP(missing, httptest.NewRequest(http.MethodGet, "/userinfo", nil))
	if missing.Code != http.StatusUnauthorized {
		t.Fatalf("missing token status = %d", missing.Code)
	}
	assertNoStore(t, missing)

	discovery := fetchJSON(t, env.handler, discoveryPath)
	if discovery["userinfo_endpoint"] != testIssuer+"/userinfo" {
		t.Fatalf("userinfo_endpoint = %v", discovery["userinfo_endpoint"])
	}
	metadata := fetchJSON(t, env.handler, metadataPath)
	if metadata["userinfo_endpoint"] != testIssuer+"/userinfo" {
		t.Fatalf("metadata userinfo_endpoint = %v", metadata["userinfo_endpoint"])
	}
}

func TestUI10OpenIDScopeRequired(t *testing.T) {
	env := newUserinfoEnv(t, store.DriverSQLite, "rs256")
	token := env.issue(t, tokenSpec{Scope: "profile email", Sub: testSubject})
	rec := env.get(t, token)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("WWW-Authenticate"); !strings.Contains(got, `error="insufficient_scope"`) {
		t.Fatalf("WWW-Authenticate = %q", got)
	}
	assertNoStore(t, rec)
	if strings.Contains(rec.Body.String(), `"sub"`) {
		t.Fatalf("403 body returned claims: %s", rec.Body.String())
	}
}

func TestUserinfoPOSTAndGETAcceptBearerHeader(t *testing.T) {
	env := newUserinfoEnv(t, store.DriverSQLite, "rs256")
	token := env.issue(t, tokenSpec{Scope: "openid profile email", Sub: testSubject})
	get := env.get(t, token)
	assertUserinfoOK(t, get)
	body := decodeUserinfo(t, get)
	if body["sub"] != testSubject || body["name"] != testUserName || body["email"] != testEmail || body["email_verified"] != true {
		t.Fatalf("body = %v", body)
	}

	post := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	env.handler.ServeHTTP(post, req)
	assertUserinfoOK(t, post)
}

func TestUserinfoRejectsUnpublishedAndUnknownJTI(t *testing.T) {
	env := newUserinfoEnv(t, store.DriverSQLite, "rs256")
	token := env.issue(t, tokenSpec{Scope: "openid", Sub: testSubject, JTI: "missing-jti", SkipStore: true})
	assertInvalidToken(t, env.get(t, token), token)
}

func TestUserinfoVerifiesES256AndEdDSA(t *testing.T) {
	for _, alg := range []string{"es256", "eddsa"} {
		t.Run(alg, func(t *testing.T) {
			env := newUserinfoEnv(t, store.DriverSQLite, alg)
			token := env.issue(t, tokenSpec{Scope: "openid", Sub: testSubject})
			assertUserinfoOK(t, env.get(t, token))
		})
	}
}

func TestUserinfoSendsNoCORS(t *testing.T) {
	env := newUserinfoEnv(t, store.DriverSQLite, "rs256")
	env.handler.corsOrigins = []string{testCORSOrigin}
	token := env.issue(t, tokenSpec{Scope: "openid", Sub: testSubject})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Origin", testCORSOrigin)
	env.handler.ServeHTTP(rec, req)
	assertUserinfoOK(t, rec)
	if got := rec.Header().Get(corsAllowOrigin); got != "" {
		t.Fatalf("userinfo sent CORS header %q", got)
	}
}

func TestUserinfoRepeatedGETReturnsSameClaims(t *testing.T) {
	env := newUserinfoEnv(t, store.DriverSQLite, "rs256")
	token := env.issue(t, tokenSpec{Scope: "openid profile", Sub: testSubject})
	first := env.get(t, token)
	second := env.get(t, token)
	assertUserinfoOK(t, first)
	assertUserinfoOK(t, second)
	if first.Body.String() != second.Body.String() {
		t.Fatal("repeated userinfo GET changed")
	}
}

type userinfoEnv struct {
	handler      *Handler
	store        *store.SQLStore
	signer       *keys.Signer
	now          time.Time
	lastCodeHash string
	nextJTI      int
}

type staticUsers map[string]UserProfile

func (s staticUsers) LookupUser(_ context.Context, sub string) (UserProfile, error) {
	return s[sub], nil
}

type tokenSpec struct {
	Scope     string
	Sub       string
	Iss       string
	Aud       string
	Exp       time.Time
	JTI       string
	SkipStore bool
}

func newUserinfoEnv(t *testing.T, driver, alg string) *userinfoEnv {
	t.Helper()
	dsn := ""
	if driver == store.DriverSQLite {
		dsn = t.TempDir() + "/userinfo.db"
	}
	return newUserinfoEnvAt(t, driver, dsn, alg)
}

func newUserinfoEnvAt(t *testing.T, driver, dsn, alg string) *userinfoEnv {
	t.Helper()
	st, master := migratedStore(t, driver, dsn)
	if _, _, err := keys.Generate(context.Background(), st, master, alg); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	users := staticUsers{
		testSubject: {Name: testUserName, Email: testEmail, EmailVerified: true},
	}
	h := New(Options{
		Issuer:   testIssuer,
		Audience: testAudience,
		Keys:     st,
		Tokens:   st,
		Users:    users,
		Now:      func() time.Time { return now },
	})
	if err := h.Register(Endpoint{Kind: Userinfo, Path: "/userinfo", Handler: h.UserinfoHandler()}); err != nil {
		t.Fatal(err)
	}
	return &userinfoEnv{
		handler: h,
		store:   st,
		signer:  keys.NewSigner(st, master),
		now:     now,
	}
}

func (e *userinfoEnv) issue(t *testing.T, spec tokenSpec) string {
	t.Helper()
	return e.issueTyped(t, accessTokenType, spec)
}

func (e *userinfoEnv) issueTyped(t *testing.T, typ string, spec tokenSpec) string {
	t.Helper()
	kid, alg, err := e.signer.CurrentKey(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return e.sign(t, e.signer, kid, alg, typ, spec)
}

func (e *userinfoEnv) issueWithHeaderAlg(t *testing.T, headerAlg string, spec tokenSpec) string {
	t.Helper()
	kid, _, err := e.signer.CurrentKey(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return e.sign(t, e.signer, kid, headerAlg, accessTokenType, spec)
}

func (e *userinfoEnv) signWithForeignKey(t *testing.T, spec tokenSpec) string {
	t.Helper()
	st, master := migratedStore(t, store.DriverSQLite, t.TempDir()+"/foreign.db")
	if _, _, err := keys.Generate(context.Background(), st, master, "rs256"); err != nil {
		t.Fatal(err)
	}
	signer := keys.NewSigner(st, master)
	kid, alg, err := signer.CurrentKey(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return e.sign(t, signer, kid, alg, accessTokenType, spec)
}

func (e *userinfoEnv) unsignedNone(t *testing.T, spec tokenSpec) string {
	t.Helper()
	kid, _, err := e.signer.CurrentKey(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	header, err := json.Marshal(map[string]string{"alg": "none", "kid": kid, "typ": accessTokenType})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(e.claims(spec))
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload) + ".e30"
}

func (e *userinfoEnv) sign(t *testing.T, signer *keys.Signer, kid, alg, typ string, spec tokenSpec) string {
	t.Helper()
	storeToken := !spec.SkipStore
	header, err := json.Marshal(map[string]string{"alg": alg, "kid": kid, "typ": typ})
	if err != nil {
		t.Fatal(err)
	}
	claims := e.claims(spec)
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	signingInput := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	sig, _, err := signer.SignKID(context.Background(), kid, []byte(signingInput))
	if err != nil {
		t.Fatal(err)
	}
	token := signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
	if storeToken {
		jti, _ := claims["jti"].(string)
		e.lastCodeHash = "code-" + jti
		exp := e.now.Add(10 * time.Minute)
		if !spec.Exp.IsZero() {
			exp = spec.Exp
		}
		if err := e.store.InsertAccessToken(context.Background(), store.AccessToken{
			JTI:       jti,
			CodeHash:  e.lastCodeHash,
			ExpiresAt: exp,
		}); err != nil {
			t.Fatal(err)
		}
	}
	return token
}

func (e *userinfoEnv) claims(spec tokenSpec) map[string]any {
	if spec.Sub == "" {
		spec.Sub = testSubject
	}
	if spec.Iss == "" {
		spec.Iss = testIssuer
	}
	if spec.Aud == "" {
		spec.Aud = testAudience
	}
	if spec.Exp.IsZero() {
		spec.Exp = e.now.Add(10 * time.Minute)
	}
	if spec.JTI == "" {
		e.nextJTI++
		spec.JTI = "jti-" + strings.Repeat("a", 8) + string(rune('0'+e.nextJTI%10))
		spec.JTI = spec.JTI + "-" + time.Now().Format("150405.000000000")
	}
	return map[string]any{
		"iss":   spec.Iss,
		"sub":   spec.Sub,
		"aud":   spec.Aud,
		"exp":   spec.Exp.Unix(),
		"iat":   e.now.Unix(),
		"jti":   spec.JTI,
		"scope": spec.Scope,
	}
}

func (e *userinfoEnv) get(t *testing.T, token string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	e.handler.ServeHTTP(rec, req)
	return rec
}

func tamperSignature(token string) string {
	parts := strings.Split(token, ".")
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	if len(sig) == 0 {
		return token + "x"
	}
	sig[0] ^= 0xff
	parts[2] = base64.RawURLEncoding.EncodeToString(sig)
	return strings.Join(parts, ".")
}

func assertUserinfoOK(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Content-Type"); got != jsonContentType {
		t.Fatalf("Content-Type = %q", got)
	}
	assertNoStore(t, rec)
}

func assertInvalidToken(t *testing.T, rec *httptest.ResponseRecorder, token string) {
	t.Helper()
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("WWW-Authenticate"); !strings.Contains(got, `error="invalid_token"`) {
		t.Fatalf("WWW-Authenticate = %q", got)
	}
	assertNoStore(t, rec)
	assertBodyHasNoToken(t, rec, token)
}

func assertNoStore(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q", got)
	}
}

func assertBodyHasNoToken(t *testing.T, rec *httptest.ResponseRecorder, token string) {
	t.Helper()
	if token != "" && strings.Contains(rec.Body.String(), token) {
		t.Fatal("response echoed the access token")
	}
	if strings.Contains(rec.Header().Get("WWW-Authenticate"), token) && token != "" {
		t.Fatal("WWW-Authenticate echoed the access token")
	}
}

func decodeUserinfo(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	return body
}
