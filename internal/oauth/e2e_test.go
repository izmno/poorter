package oauth_test

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/izmno/poorter/internal/store"
)

func TestE2E01RunsOnSQLiteAndMySQL(t *testing.T) {
	seen := map[string]bool{}
	for _, tc := range e2eDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			env := startE2E(t, tc.driver)
			rp := newRelyingParty(t, env)
			doc := rp.discover()
			if doc.Issuer != env.issuer {
				t.Fatal("discovery issuer mismatch")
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
			claims := rp.verifyIDToken(tokens.IDToken, nonce)
			if claims["nonce"] != nonce {
				t.Fatal("verified nonce does not match the nonce sent")
			}
			if claims["iss"] != env.issuer {
				t.Fatal("verified issuer does not match discovery")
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
			doc := rp.discover()
			var keys e2eJWKSet
			rp.getJSON(doc.JWKSURI, &keys)

			if _, err := verifyE2EIDToken(tamperE2ESignature(tokens.IDToken), doc.Issuer, rp.clientID, nonce, keys); err == nil {
				t.Fatal("tampered id token signature was accepted")
			}
			if _, err := verifyE2EIDToken(tokens.IDToken, doc.Issuer, rp.clientID, nonce+"-other", keys); err == nil {
				t.Fatal("id token nonce mismatch was accepted")
			}
			if _, err := verifyE2EIDToken(tokens.IDToken, "https://other.example.com", rp.clientID, nonce, keys); err == nil {
				t.Fatal("id token issuer mismatch was accepted")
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
			second := rp.refresh(first.RefreshToken)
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
			claims := rp.verifyIDToken(tokens.IDToken, nonce)
			status, body := rp.userinfo(tokens.AccessToken)
			if status != http.StatusOK {
				t.Fatalf("userinfo status = %d", status)
			}
			sub, _ := body["sub"].(string)
			idSub, _ := claims["sub"].(string)
			if sub == "" || sub != idSub {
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
			latest := rp.refresh(first.RefreshToken)
			if status := rp.revoke(latest.RefreshToken); status != http.StatusOK {
				t.Fatalf("revoke status = %d", status)
			}
			status, errCode := rp.refreshStatus(latest.RefreshToken)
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
			r1 := first.RefreshToken
			rotated := rp.refresh(r1)
			r2 := rotated.RefreshToken
			status, errCode := rp.refreshStatus(r1)
			if status != http.StatusBadRequest || errCode != "invalid_grant" {
				t.Fatalf("replayed refresh status = %d error = %q", status, errCode)
			}
			status, errCode = rp.refreshStatus(r2)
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
