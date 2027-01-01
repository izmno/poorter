package oauth

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/izmno/poorter/internal/store"
)

func TestRES01ListedResourceBecomesAudience(t *testing.T) {
	for _, tc := range oauthDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			env := newTokenEnv(t, tc.driver, nil)
			code := env.issue(t, "scope=openid", "nonce="+testNonce, "resource="+url.QueryEscape(testResource))
			rec := env.post(t, publicTokenForm(code, testVerifier))
			assertTokenOK(t, rec)
			claims := verifyAccessToken(t, env, decodeTokenBody(t, rec)["access_token"].(string))
			if claims["aud"] != testResource {
				t.Fatalf("aud = %v, want %s", claims["aud"], testResource)
			}
		})
	}
}

func TestRES02UnlistedResourceRefusedAtAuthorization(t *testing.T) {
	h, _ := testHandler(t, store.DriverSQLite, true)
	rec := getAuthorize(t, h, validQuery("state=xyz", "resource="+url.QueryEscape("https://other.example.com/")))
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
	loc := rec.Header().Get("Location")
	if !strings.Contains(loc, "error=invalid_target") {
		t.Fatalf("Location = %q, want error=invalid_target", loc)
	}
	if !strings.Contains(loc, "state=xyz") {
		t.Fatalf("Location = %q, want state=xyz", loc)
	}
}

func TestRES03UnlistedResourceRefusedAtToken(t *testing.T) {
	for _, tc := range oauthDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			env := newTokenEnv(t, tc.driver, nil)
			code := env.issue(t, "scope=openid", "nonce="+testNonce)
			form := publicTokenForm(code, testVerifier)
			form.Set("resource", "https://other.example.com/")
			assertTokenError(t, env.post(t, form), http.StatusBadRequest, "invalid_target")
		})
	}
}

func TestRES04TokenResourceMatchesAuthorizationResource(t *testing.T) {
	for _, tc := range oauthDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			env := newTokenEnv(t, tc.driver, nil)
			code := env.issue(t, "scope=openid", "nonce="+testNonce, "resource="+url.QueryEscape(testResource))
			form := publicTokenForm(code, testVerifier)
			form.Set("resource", testResource2)
			assertTokenError(t, env.post(t, form), http.StatusBadRequest, "invalid_target")
		})
	}
}

func TestRES05ResourceOnlyAtTokenEndpoint(t *testing.T) {
	for _, tc := range oauthDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			env := newTokenEnv(t, tc.driver, nil)
			code := env.issue(t, "scope=openid", "nonce="+testNonce)
			form := publicTokenForm(code, testVerifier)
			form.Set("resource", testResource)
			assertTokenError(t, env.post(t, form), http.StatusBadRequest, "invalid_target")
		})
	}
}

func TestRES06MoreThanOneResourceRefused(t *testing.T) {
	h, _ := testHandler(t, store.DriverSQLite, true)
	auth := getAuthorize(t, h, validQuery("state=xyz")+"&resource="+url.QueryEscape(testResource)+"&resource="+url.QueryEscape(testResource2))
	assertRedirectError(t, auth, "invalid_target", "xyz")

	env := newTokenEnv(t, store.DriverSQLite, nil)
	code := env.issue(t, "scope=openid", "nonce="+testNonce, "resource="+url.QueryEscape(testResource))
	form := publicTokenForm(code, testVerifier)
	form["resource"] = []string{testResource, testResource2}
	assertTokenError(t, env.post(t, form), http.StatusBadRequest, "invalid_target")
}

func TestRES07IssOnSuccessfulAuthorizationResponses(t *testing.T) {
	for _, tc := range oauthDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			h, _ := testHandler(t, tc.driver, true)
			rec := getAuthorize(t, h, validQuery("state=xyz"))
			if rec.Code != http.StatusFound {
				t.Fatalf("status = %d", rec.Code)
			}
			loc := rec.Header().Get("Location")
			if !strings.Contains(loc, "iss=https%3A%2F%2Fauth.example.com") {
				t.Fatalf("Location = %q, want iss", loc)
			}
			if parseLocation(t, rec).Query().Get("code") == "" {
				t.Fatal("missing code")
			}
		})
	}
}

func TestRES08IssOnErrorAuthorizationResponses(t *testing.T) {
	h, _ := testHandler(t, store.DriverSQLite, true)
	rec := getAuthorize(t, h, "response_type=code&client_id="+testClientID+"&redirect_uri="+url.QueryEscape(testRedirect)+"&code_challenge_method=S256&state=xyz")
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d", rec.Code)
	}
	loc := rec.Header().Get("Location")
	if !strings.Contains(loc, "error=invalid_request") {
		t.Fatalf("Location = %q, want error=invalid_request", loc)
	}
	if !strings.Contains(loc, "iss=https%3A%2F%2Fauth.example.com") {
		t.Fatalf("Location = %q, want iss", loc)
	}
}

func TestRES10DefaultAudienceWithoutResource(t *testing.T) {
	for _, tc := range oauthDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			env := newTokenEnv(t, tc.driver, nil)
			code := env.issue(t, "scope=openid", "nonce="+testNonce)
			rec := env.post(t, publicTokenForm(code, testVerifier))
			assertTokenOK(t, rec)
			claims := verifyAccessToken(t, env, decodeTokenBody(t, rec)["access_token"].(string))
			if claims["aud"] != testAudience {
				t.Fatalf("aud = %v, want %s", claims["aud"], testAudience)
			}
		})
	}
}

func TestRES11RefreshKeepsGrantResource(t *testing.T) {
	for _, tc := range oauthDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			env := newTokenEnv(t, tc.driver, nil)
			code := env.issue(t, "scope="+url.QueryEscape("openid offline_access"), "nonce="+testNonce, "resource="+url.QueryEscape(testResource))
			issued := env.post(t, publicTokenForm(code, testVerifier))
			assertTokenOK(t, issued)
			refresh := decodeTokenBody(t, issued)["refresh_token"].(string)
			rec := env.post(t, refreshForm(refresh, testClientID, ""))
			assertTokenOK(t, rec)
			claims := verifyAccessToken(t, env, decodeTokenBody(t, rec)["access_token"].(string))
			if claims["aud"] != testResource {
				t.Fatalf("aud = %v, want %s", claims["aud"], testResource)
			}

			plain := newTokenEnv(t, tc.driver, nil)
			plainCode := plain.issue(t, "scope="+url.QueryEscape("openid offline_access"), "nonce="+testNonce)
			plainIssued := plain.post(t, publicTokenForm(plainCode, testVerifier))
			assertTokenOK(t, plainIssued)
			plainRefresh := decodeTokenBody(t, plainIssued)["refresh_token"].(string)
			plainRec := plain.post(t, refreshForm(plainRefresh, testClientID, ""))
			assertTokenOK(t, plainRec)
			plainClaims := verifyAccessToken(t, plain, decodeTokenBody(t, plainRec)["access_token"].(string))
			if plainClaims["aud"] != testAudience {
				t.Fatalf("default aud = %v, want %s", plainClaims["aud"], testAudience)
			}
		})
	}
}

func TestRES12RefreshCannotChangeResource(t *testing.T) {
	for _, tc := range oauthDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			env := newTokenEnv(t, tc.driver, nil)
			code := env.issue(t, "scope="+url.QueryEscape("openid offline_access"), "nonce="+testNonce, "resource="+url.QueryEscape(testResource))
			issued := env.post(t, publicTokenForm(code, testVerifier))
			assertTokenOK(t, issued)
			refresh := decodeTokenBody(t, issued)["refresh_token"].(string)
			changed := refreshForm(refresh, testClientID, "")
			changed.Set("resource", testResource2)
			assertTokenError(t, env.post(t, changed), http.StatusBadRequest, "invalid_target")

			plain := newTokenEnv(t, tc.driver, nil)
			plainCode := plain.issue(t, "scope="+url.QueryEscape("openid offline_access"), "nonce="+testNonce)
			plainIssued := plain.post(t, publicTokenForm(plainCode, testVerifier))
			assertTokenOK(t, plainIssued)
			plainRefresh := decodeTokenBody(t, plainIssued)["refresh_token"].(string)
			added := refreshForm(plainRefresh, testClientID, "")
			added.Set("resource", testResource)
			assertTokenError(t, plain.post(t, added), http.StatusBadRequest, "invalid_target")
		})
	}
}

func TestRES13ResourceSyntax(t *testing.T) {
	for _, tc := range oauthDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			env := newTokenEnv(t, tc.driver, nil)
			code := env.issue(t, "scope=openid", "nonce="+testNonce, "resource="+url.QueryEscape(testResource))
			frag := publicTokenForm(code, testVerifier)
			frag.Set("resource", testResource+"#x")
			assertTokenError(t, env.post(t, frag), http.StatusBadRequest, "invalid_target")

			code = env.issue(t, "scope=openid", "nonce="+testNonce, "resource="+url.QueryEscape(testResource))
			slash := publicTokenForm(code, testVerifier)
			slash.Set("resource", testResource+"/")
			assertTokenError(t, env.post(t, slash), http.StatusBadRequest, "invalid_target")
		})
	}
}

func TestResourceAudienceKeepsUserinfoAndRevoke(t *testing.T) {
	for _, tc := range oauthDSNs(t) {
		t.Run(tc.driver, func(t *testing.T) {
			env := newTokenEnv(t, tc.driver, nil)
			code := env.issue(t, "scope="+url.QueryEscape("openid offline_access"), "nonce="+testNonce, "resource="+url.QueryEscape(testResource))
			issued := env.post(t, publicTokenForm(code, testVerifier))
			assertTokenOK(t, issued)
			body := decodeTokenBody(t, issued)
			access := body["access_token"].(string)
			if userinfoStatus(t, env, access) != http.StatusOK {
				t.Fatal("userinfo refused an access token whose audience is the resource")
			}
			assertRevokeOK(t, env.revoke(t, revokeForm(access, testClientID, "")))
			if userinfoStatus(t, env, access) != http.StatusUnauthorized {
				t.Fatal("userinfo accepted a revoked resource-audience access token")
			}
		})
	}
}

func TestMatchingTokenResourceAccepted(t *testing.T) {
	env := newTokenEnv(t, store.DriverSQLite, nil)
	code := env.issue(t, "scope=openid", "nonce="+testNonce, "resource="+url.QueryEscape(testResource))
	form := publicTokenForm(code, testVerifier)
	form.Set("resource", testResource)
	rec := env.post(t, form)
	assertTokenOK(t, rec)
	claims := verifyAccessToken(t, env, decodeTokenBody(t, rec)["access_token"].(string))
	if claims["aud"] != testResource {
		t.Fatalf("aud = %v, want %s", claims["aud"], testResource)
	}
}
