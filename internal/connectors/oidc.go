package connectors

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/izmno/poorter/internal/oauth"
	"github.com/izmno/poorter/internal/store"
)

type oidcConnector struct {
	cfg         Config
	callbackURL string
	fetch       Fetcher
	now         func() time.Time
	randRead    func([]byte) (int, error)
}

type discoveryDocument struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
	IssParameterSupported bool   `json:"authorization_response_iss_parameter_supported"`
}

type tokenResponse struct {
	AccessToken string `json:"access_token"`
	IDToken     string `json:"id_token"`
	TokenType   string `json:"token_type"`
	Error       string `json:"error"`
}

func newOIDCConnector(cfg Config, issuer string, fetcher Fetcher, now func() time.Time) (*oidcConnector, error) {
	if strings.TrimSpace(cfg.Name) == "" || strings.TrimSpace(cfg.Issuer) == "" || strings.TrimSpace(cfg.ClientID) == "" {
		return nil, fmt.Errorf("connector is missing a required value")
	}
	if cfg.SubjectClaim == "" {
		cfg.SubjectClaim = "sub"
	}
	if cfg.EmailClaim == "" {
		cfg.EmailClaim = "email"
	}
	if cfg.NameClaim == "" {
		cfg.NameClaim = "name"
	}
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{"openid"}
	}
	return &oidcConnector{
		cfg:         cfg,
		callbackURL: strings.TrimRight(issuer, "/") + callbackPrefix + cfg.Name,
		fetch:       fetcher,
		now:         now,
		randRead:    rand.Read,
	}, nil
}

func (c *oidcConnector) Name() string { return c.cfg.Name }

func (c *oidcConnector) Issuer() string { return c.cfg.Issuer }

func (c *oidcConnector) CallbackIssRequired(ctx context.Context) (bool, error) {
	doc, err := c.discover(ctx)
	if err != nil {
		return false, err
	}
	return doc.IssParameterSupported, nil
}

func (c *oidcConnector) Start(ctx context.Context, pending oauth.PendingAuthorization) (StartResult, error) {
	doc, err := c.discover(ctx)
	if err != nil {
		return StartResult{}, err
	}
	state, err := randomURL(c.randRead, stateBytes)
	if err != nil {
		return StartResult{}, err
	}
	nonce, err := randomURL(c.randRead, nonceBytes)
	if err != nil {
		return StartResult{}, err
	}
	verifier, err := randomURL(c.randRead, verifierBytes)
	if err != nil {
		return StartResult{}, err
	}
	cookie, err := randomURL(c.randRead, nonceBytes)
	if err != nil {
		return StartResult{}, err
	}
	redirect, err := authorizationRedirect(doc.AuthorizationEndpoint, c.cfg.ClientID, c.callbackURL, strings.Join(c.cfg.Scopes, " "), state, nonce, pkceChallenge(verifier))
	if err != nil {
		return StartResult{}, err
	}
	_ = pending
	return StartResult{
		RedirectURL:  redirect,
		State:        state,
		Nonce:        nonce,
		PKCEVerifier: verifier,
		CookieNonce:  cookie,
	}, nil
}

func (c *oidcConnector) Finish(ctx context.Context, rec store.UpstreamState, code string) (Identity, error) {
	doc, err := c.discover(ctx)
	if err != nil {
		return Identity{}, err
	}
	tokens, err := c.exchange(ctx, doc.TokenEndpoint, code, rec.PKCEVerifier)
	if err != nil {
		return Identity{}, err
	}
	if tokens.IDToken == "" {
		return Identity{}, fmt.Errorf("upstream token response is missing an id token")
	}
	keys, err := c.jwks(ctx, doc.JWKSURI)
	if err != nil {
		return Identity{}, err
	}
	claims, err := validateIDToken(tokens.IDToken, c.cfg.Issuer, c.cfg.ClientID, rec.Nonce, keys, c.now())
	if err != nil {
		return Identity{}, err
	}
	subject, err := subjectFromClaims(claims, c.cfg.SubjectClaim, c.cfg.EmailClaim)
	if err != nil {
		return Identity{}, err
	}
	email, _ := claimString(claims, c.cfg.EmailClaim)
	name, _ := claimString(claims, c.cfg.NameClaim)
	verified, _ := claims["email_verified"].(bool)
	return Identity{
		Issuer:        c.cfg.Issuer,
		Subject:       subject,
		AuthTime:      authTimeFromClaims(claims, c.now()),
		Email:         email,
		EmailVerified: verified,
		DisplayName:   name,
		Claims:        claims,
	}, nil
}

func authTimeFromClaims(claims map[string]any, now time.Time) time.Time {
	authTime, ok := numericDate(claims["auth_time"])
	if !ok {
		return time.Time{}
	}
	if authTime.After(now.Add(clockSkew)) {
		return time.Time{}
	}
	return authTime
}

func subjectFromClaims(claims map[string]any, subjectClaim, emailClaim string) (string, error) {
	subject, _ := claimString(claims, subjectClaim)
	if subject == "" {
		return "", fmt.Errorf("upstream id token is missing a subject")
	}
	if subjectClaim == emailClaim || subjectClaim == "email" {
		verified, _ := claims["email_verified"].(bool)
		if !verified {
			return "", fmt.Errorf("upstream email subject is not verified")
		}
	}
	return subject, nil
}

func (c *oidcConnector) discover(ctx context.Context) (discoveryDocument, error) {
	rawURL := strings.TrimRight(c.cfg.Issuer, "/") + "/.well-known/openid-configuration"
	result, err := c.fetch.Fetch(ctx, rawURL)
	if err != nil {
		return discoveryDocument{}, err
	}
	var doc discoveryDocument
	if err := json.Unmarshal(result.Body, &doc); err != nil {
		return discoveryDocument{}, fmt.Errorf("upstream discovery is invalid")
	}
	if doc.Issuer != c.cfg.Issuer {
		return discoveryDocument{}, fmt.Errorf("upstream discovery issuer mismatch")
	}
	if !httpsEndpoint(doc.AuthorizationEndpoint) || !httpsEndpoint(doc.TokenEndpoint) || !httpsEndpoint(doc.JWKSURI) {
		return discoveryDocument{}, fmt.Errorf("upstream discovery endpoints are invalid")
	}
	return doc, nil
}

func (c *oidcConnector) exchange(ctx context.Context, tokenEndpoint, code, verifier string) (tokenResponse, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", c.callbackURL)
	form.Set("client_id", c.cfg.ClientID)
	form.Set("client_secret", c.cfg.ClientSecret)
	form.Set("code_verifier", verifier)
	result, err := c.fetch.PostForm(ctx, tokenEndpoint, form.Encode())
	if err != nil {
		return tokenResponse{}, err
	}
	var tokens tokenResponse
	if err := json.Unmarshal(result.Body, &tokens); err != nil {
		return tokenResponse{}, fmt.Errorf("upstream token response is invalid")
	}
	if tokens.Error != "" {
		return tokenResponse{}, fmt.Errorf("upstream token exchange failed")
	}
	return tokens, nil
}

func (c *oidcConnector) jwks(ctx context.Context, jwksURI string) (jwkSet, error) {
	result, err := c.fetch.Fetch(ctx, jwksURI)
	if err != nil {
		return jwkSet{}, err
	}
	var keys jwkSet
	if err := json.Unmarshal(result.Body, &keys); err != nil {
		return jwkSet{}, fmt.Errorf("upstream jwks is invalid")
	}
	return keys, nil
}

func authorizationRedirect(endpoint, clientID, redirectURI, scopes, state, nonce, challenge string) (string, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return "", fmt.Errorf("upstream authorization endpoint is invalid")
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", clientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("scope", scopes)
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func pkceChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func randomURL(randRead func([]byte) (int, error), n int) (string, error) {
	buf := make([]byte, n)
	if _, err := randRead(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func httpsEndpoint(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
		return false
	}
	return true
}

func claimString(claims map[string]any, name string) (string, bool) {
	value, ok := claims[name]
	if !ok {
		return "", false
	}
	s, ok := value.(string)
	return s, ok
}
