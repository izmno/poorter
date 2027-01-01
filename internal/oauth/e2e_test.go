package oauth_test

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/izmno/poorter/internal/store"
)

func TestE2E01RunsOnSQLiteAndMySQL(t *testing.T) {
	seen := map[string]bool{}
	for _, tc := range e2eDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			env := startE2E(t, tc.driver)
			rp := newRelyingParty(t, env)
			provider := rp.provider()
			if provider.Endpoint().AuthURL == "" || provider.Endpoint().TokenURL == "" {
				t.Fatal("discovery is missing an endpoint")
			}
			seen[tc.driver] = true
		})
	}
	if !seen[store.DriverSQLite] {
		t.Fatal("sqlite run missing")
	}
	if os.Getenv("CI") != "" && !seen[store.DriverMySQL] {
		t.Fatal("mysql run missing")
	}
}

func TestE2E02SignInWithPKCE(t *testing.T) {
	for _, tc := range e2eDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			env := startE2E(t, tc.driver)
			rp := newRelyingParty(t, env)
			tokens, _ := rp.signIn()
			if tokens.AccessToken == "" || tokens.IDToken == "" || tokens.RefreshToken == "" {
				t.Fatal("sign-in did not return access, id, and refresh tokens")
			}
			if tokens.TokenType != "Bearer" {
				t.Fatalf("token_type = %q", tokens.TokenType)
			}
		})
	}
}

func TestE2E03VerifyIDTokenThroughDiscoveryAndJWKS(t *testing.T) {
	for _, tc := range e2eDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			env := startE2E(t, tc.driver)
			rp := newRelyingParty(t, env)
			tokens, nonce := rp.signIn()
			idToken := rp.verifyIDToken(tokens.IDToken, tokens.AccessToken, nonce)
			if idToken.Nonce != nonce {
				t.Fatal("verified nonce does not match the nonce sent")
			}
			if idToken.Issuer != env.issuer {
				t.Fatal("verified issuer does not match discovery")
			}
			if idToken.AccessTokenHash == "" {
				t.Fatal("id token is missing at_hash")
			}
		})
	}
}

func TestE2E04BrokenIDTokenChecksFail(t *testing.T) {
	for _, tc := range e2eDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			env := startE2E(t, tc.driver)
			rp := newRelyingParty(t, env)
			tokens, nonce := rp.signIn()
			idToken := rp.verifyIDToken(tokens.IDToken, tokens.AccessToken, nonce)
			if idToken.Subject == "" {
				t.Fatal("unmodified id token did not verify")
			}

			if _, err := rp.verifyIDTokenErr(tamperE2ESignature(tokens.IDToken), tokens.AccessToken, nonce, rp.clientID, env.issuer, nil); err == nil {
				t.Fatal("tampered id token signature was accepted")
			}
			if _, err := rp.verifyIDTokenErr(tokens.IDToken, tokens.AccessToken, nonce+"-other", rp.clientID, env.issuer, nil); err == nil {
				t.Fatal("id token nonce mismatch was accepted")
			}
			if _, err := rp.verifyIDTokenErr(tokens.IDToken, tokens.AccessToken, nonce, rp.clientID, "https://other.example.com", nil); err == nil {
				t.Fatal("id token issuer mismatch was accepted")
			}
			if _, err := rp.verifyIDTokenErr(tokens.IDToken, tokens.AccessToken, nonce, "other-app", env.issuer, nil); err == nil {
				t.Fatal("id token audience mismatch was accepted")
			}
			expiredNow := func() time.Time { return idToken.Expiry.Add(time.Second) }
			if _, err := rp.verifyIDTokenErr(tokens.IDToken, tokens.AccessToken, nonce, rp.clientID, env.issuer, expiredNow); err == nil {
				t.Fatal("expired id token was accepted")
			}
		})
	}
}

func TestE2E05RefreshIssuesNewTokens(t *testing.T) {
	for _, tc := range e2eDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			env := startE2E(t, tc.driver)
			rp := newRelyingParty(t, env)
			first, _ := rp.signIn()
			second := rp.refresh(first)
			if second.AccessToken == "" || second.AccessToken == first.AccessToken {
				t.Fatal("refresh did not issue a new access token")
			}
			if second.RefreshToken == "" || second.RefreshToken == first.RefreshToken {
				t.Fatal("refresh did not issue a new refresh token")
			}
		})
	}
}

func TestE2E06UserinfoSubjectMatchesIDToken(t *testing.T) {
	for _, tc := range e2eDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			env := startE2E(t, tc.driver)
			rp := newRelyingParty(t, env)
			tokens, nonce := rp.signIn()
			idToken := rp.verifyIDToken(tokens.IDToken, tokens.AccessToken, nonce)
			status, sub := rp.userinfo(tokens.AccessToken)
			if status != http.StatusOK {
				t.Fatalf("userinfo status = %d", status)
			}
			if sub == "" || sub != idToken.Subject {
				t.Fatal("userinfo sub does not match the id token sub")
			}
		})
	}
}

func TestE2E07RevokeRefreshToken(t *testing.T) {
	for _, tc := range e2eDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			env := startE2E(t, tc.driver)
			rp := newRelyingParty(t, env)
			first, _ := rp.signIn()
			latest := rp.refresh(first)
			if status := rp.revoke(latest.RefreshToken); status != http.StatusOK {
				t.Fatalf("revoke status = %d", status)
			}
			status, errCode := rp.refreshStatus(latest)
			if status != http.StatusBadRequest || errCode != "invalid_grant" {
				t.Fatalf("refresh after revoke status = %d error = %q", status, errCode)
			}
		})
	}
}

func TestE2E08RefreshReuseDetection(t *testing.T) {
	for _, tc := range e2eDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			env := startE2E(t, tc.driver)
			rp := newRelyingParty(t, env)
			first, _ := rp.signIn()
			rotated := rp.refresh(first)
			status, errCode := rp.refreshStatus(first)
			if status != http.StatusBadRequest || errCode != "invalid_grant" {
				t.Fatalf("replayed refresh status = %d error = %q", status, errCode)
			}
			status, errCode = rp.refreshStatus(rotated)
			if status != http.StatusBadRequest || errCode != "invalid_grant" {
				t.Fatalf("refresh after reuse status = %d error = %q", status, errCode)
			}
		})
	}
}

func TestE2E09GenericRelyingPartyOnly(t *testing.T) {
	files := []string{"e2e_test.go", "e2e_helpers_test.go"}
	forbidden := []string{
		strings.Join([]string{"As", "semble"}, ""),
		strings.Join([]string{"as", "semble"}, ""),
		strings.Join([]string{"authen", "tik"}, ""),
	}
	for _, name := range files {
		body, err := os.ReadFile(filepath.Join(".", name))
		if err != nil {
			t.Fatal(err)
		}
		text := string(body)
		for _, item := range forbidden {
			if strings.Contains(text, item) {
				t.Fatalf("%s refers to a specific application", name)
			}
		}
	}
}
