package clients

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestCIMD01HTTPSClientIDResolvedFromDocument(t *testing.T) {
	env := startCIMDEnv(t)
	id := env.docURL("/oauth.json")
	env.handler.setBody(env.validDoc(id, "https://client.example.com/cb"))
	res := env.resolverFor(Policy{
		Mode: ModeAllowlist,
		Allowlist: []AllowlistEntry{{
			URL:          id,
			RedirectURIs: []string{"https://client.example.com/cb"},
		}},
	})

	got := res.Authorize(context.Background(), id, "https://client.example.com/cb")
	if got.ErrorPage {
		t.Fatal("allowed CIMD client was refused")
	}
	if got.Client.ID != id {
		t.Fatalf("client_id = %q, want %q", got.Client.ID, id)
	}
	if !got.Client.CIMD {
		t.Fatal("resolved client was not marked as CIMD")
	}
	if env.requests.Load() != 1 {
		t.Fatalf("document requests = %d, want 1", env.requests.Load())
	}
}

func TestCIMD01ClientIDComparedAsPlainString(t *testing.T) {
	env := startCIMDEnv(t)
	id := env.docURL("/oauth.json")
	env.handler.setBody(env.validDoc(id))
	other := env.docURL("/oauth.json/")
	res := env.resolverFor(Policy{
		Mode: ModeAllowlist,
		Allowlist: []AllowlistEntry{
			{URL: id, RedirectURIs: []string{"https://client.example.com/cb"}},
		},
	})
	if _, err := res.Resolve(context.Background(), other); err == nil {
		t.Fatal("client_id with a trailing slash matched the allowlist URL")
	}
}

func TestCIMD02DocumentClientIDMustEqualURL(t *testing.T) {
	env := startCIMDEnv(t)
	id := env.docURL("/oauth.json")
	env.handler.setBody(env.validDoc(env.docURL("/other.json")))
	res := env.resolverFor(Policy{
		Mode: ModeAllowlist,
		Allowlist: []AllowlistEntry{{
			URL:          id,
			RedirectURIs: []string{"https://client.example.com/cb"},
		}},
	})
	got := res.Authorize(context.Background(), id, "https://client.example.com/cb")
	if !got.ErrorPage || got.Status != http.StatusBadRequest || got.Location != "" {
		t.Fatalf("mismatched document client_id was not refused without redirect: %+v", got)
	}
}

func TestCIMD03NestedSecretAndKeyFieldsRefused(t *testing.T) {
	env := startCIMDEnv(t)
	id := env.docURL("/oauth.json")
	env.handler.setBody(`{"client_id":"` + id + `","redirect_uris":["https://client.example.com/cb"],"software_statement":{"client_secret":"s3cr3t-value","jwks_uri":"https://client.example.com/jwks.json"}}`)
	res := env.resolverFor(Policy{
		Mode: ModeAllowlist,
		Allowlist: []AllowlistEntry{{
			URL:          id,
			RedirectURIs: []string{"https://client.example.com/cb"},
		}},
	})
	_, err := res.Resolve(context.Background(), id)
	if err == nil {
		t.Fatal("nested secret or key field was accepted")
	}
	if strings.Contains(err.Error(), "s3cr3t-value") {
		t.Fatal("error contained a secret")
	}
}

func TestCIMD03PublicClientsOnly(t *testing.T) {
	cases := []struct {
		name string
		doc  map[string]any
	}{
		{name: "client_secret", doc: map[string]any{"client_secret": "s3cr3t-value"}},
		{name: "secret-basic", doc: map[string]any{"token_endpoint_auth_method": "client_secret_basic"}},
		{name: "secret-post", doc: map[string]any{"token_endpoint_auth_method": "client_secret_post"}},
		{name: "jwks_uri", doc: map[string]any{"jwks_uri": "https://client.example.com/jwks.json"}},
		{name: "jwks", doc: map[string]any{"jwks": map[string]any{"keys": []any{}}}},
		{name: "private-key", doc: map[string]any{"private_key": "-----BEGIN PRIVATE KEY-----"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := startCIMDEnv(t)
			id := env.docURL("/oauth.json")
			doc := map[string]any{
				"client_id":                  id,
				"redirect_uris":              []string{"https://client.example.com/cb"},
				"token_endpoint_auth_method": "none",
				"grant_types":                []string{"authorization_code"},
				"response_types":             []string{"code"},
			}
			for k, v := range tc.doc {
				doc[k] = v
			}
			body, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			env.handler.setBody(string(body))
			res := env.resolverFor(Policy{
				Mode: ModeAllowlist,
				Allowlist: []AllowlistEntry{{
					URL:          id,
					RedirectURIs: []string{"https://client.example.com/cb"},
				}},
			})
			got, err := res.Resolve(context.Background(), id)
			if err == nil {
				t.Fatal("document with secret or keys was accepted")
			}
			if strings.Contains(err.Error(), "s3cr3t-value") {
				t.Fatal("error contained a secret")
			}
			if got.Confidential || got.Secret != "" {
				t.Fatal("refused document produced a confidential client")
			}
		})
	}
}

func TestCIMDDocumentRefusesUnicodeAndTrailingDotRedirect(t *testing.T) {
	for _, redirect := range []string{"https://exämple.com/cb", "https://client.example.com./cb"} {
		env := startCIMDEnv(t)
		id := env.docURL("/oauth.json")
		env.handler.setBody(env.validDoc(id, redirect))
		res := env.resolverFor(Policy{
			Mode: ModeAllowlist,
			Allowlist: []AllowlistEntry{{
				URL:          id,
				RedirectURIs: []string{"https://client.example.com/cb"},
			}},
		})
		if _, err := res.Resolve(context.Background(), id); err == nil {
			t.Fatalf("document redirect URI %q was accepted", redirect)
		}
	}
}

func TestCIMD04MixedGrantAndResponseTypes(t *testing.T) {
	env := startCIMDEnv(t)
	id := env.docURL("/oauth.json")
	env.handler.setBody(`{"client_id":"` + id + `","redirect_uris":["https://client.example.com/cb"],"grant_types":["authorization_code","implicit","refresh_token"],"response_types":["code","token"]}`)
	res := env.resolverFor(Policy{
		Mode: ModeAllowlist,
		Allowlist: []AllowlistEntry{{
			URL:          id,
			RedirectURIs: []string{"https://client.example.com/cb"},
		}},
	})
	got, err := res.Resolve(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got.GrantTypes, ",") != "authorization_code,refresh_token" {
		t.Fatalf("grant_types = %v, want supported intersection", got.GrantTypes)
	}
	if strings.Join(got.ResponseTypes, ",") != "code" {
		t.Fatalf("response_types = %v, want [code]", got.ResponseTypes)
	}
}

func TestCIMD04EmptyGrantOrResponseIntersection(t *testing.T) {
	env := startCIMDEnv(t)
	id := env.docURL("/oauth.json")
	env.handler.setBody(`{"client_id":"` + id + `","redirect_uris":["https://client.example.com/cb"],"response_types":["token"]}`)
	res := env.resolverFor(Policy{
		Mode: ModeAllowlist,
		Allowlist: []AllowlistEntry{{
			URL:          id,
			RedirectURIs: []string{"https://client.example.com/cb"},
		}},
	})
	_, err := res.Resolve(context.Background(), id)
	if err == nil {
		t.Fatal("response_types [token] was accepted")
	}
	var resolveErr *ResolveError
	if !asResolveError(err, &resolveErr) || !resolveErr.InvalidClient() {
		t.Fatalf("err = %v, want invalid_client", err)
	}
	if !strings.Contains(err.Error(), "invalid_client") {
		t.Fatalf("err = %v, want invalid_client", err)
	}

	env.handler.setBody(`{"client_id":"` + id + `","redirect_uris":["https://client.example.com/cb"],"grant_types":["implicit"]}`)
	_, err = res.Resolve(context.Background(), id)
	if err == nil {
		t.Fatal("unsupported grant_types were accepted")
	}
}

func TestCIMD05CacheLifetimeBounds(t *testing.T) {
	env := startCIMDEnv(t)
	id := env.docURL("/oauth.json")
	env.handler.setBody(env.validDoc(id))
	env.handler.maxAge = "10"
	res := env.resolverFor(Policy{
		Mode: ModeAllowlist,
		Allowlist: []AllowlistEntry{{
			URL:          id,
			RedirectURIs: []string{"https://client.example.com/cb"},
		}},
	})
	if _, err := res.Resolve(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	env.clock.Advance(2 * time.Minute)
	if _, err := res.Resolve(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	if env.requests.Load() != 1 {
		t.Fatalf("max-age=10 refetch count = %d, want cached copy", env.requests.Load())
	}

	env2 := startCIMDEnv(t)
	id2 := env2.docURL("/oauth.json")
	env2.handler.setBody(env2.validDoc(id2))
	env2.handler.maxAge = "86400"
	res2 := env2.resolverFor(Policy{
		Mode: ModeAllowlist,
		Allowlist: []AllowlistEntry{{
			URL:          id2,
			RedirectURIs: []string{"https://client.example.com/cb"},
		}},
	})
	if _, err := res2.Resolve(context.Background(), id2); err != nil {
		t.Fatal(err)
	}
	env2.clock.Advance(61 * time.Minute)
	if _, err := res2.Resolve(context.Background(), id2); err != nil {
		t.Fatal(err)
	}
	if env2.requests.Load() != 2 {
		t.Fatalf("max-age=86400 requests = %d, want a refetch after 1 hour", env2.requests.Load())
	}
}

func TestCacheLimitClampedTo1000(t *testing.T) {
	if got := newDocumentCache(5000); got.limit != 1000 {
		t.Fatalf("limit = %d, want 1000", got.limit)
	}
	if got := newDocumentCache(0); got.limit != 1000 {
		t.Fatalf("default limit = %d, want 1000", got.limit)
	}
	if got := newDocumentCache(10); got.limit != 10 {
		t.Fatalf("limit = %d, want 10", got.limit)
	}
}

func TestCIMD05CachesDespiteNoStoreAndInvalidMaxAge(t *testing.T) {
	for _, directive := range []string{"no-store", "no-cache", "max-age=not-a-number"} {
		t.Run(directive, func(t *testing.T) {
			env := startCIMDEnv(t)
			id := env.docURL("/oauth.json")
			env.handler.setBody(env.validDoc(id))
			env.handler.mu.Lock()
			env.handler.header.Set("Cache-Control", directive)
			env.handler.maxAge = ""
			env.handler.mu.Unlock()
			res := env.resolverFor(Policy{
				Mode: ModeAllowlist,
				Allowlist: []AllowlistEntry{{
					URL:          id,
					RedirectURIs: []string{"https://client.example.com/cb"},
				}},
			})
			if _, err := res.Resolve(context.Background(), id); err != nil {
				t.Fatal(err)
			}
			env.clock.Advance(2 * time.Minute)
			if _, err := res.Resolve(context.Background(), id); err != nil {
				t.Fatal(err)
			}
			if env.requests.Load() != 1 {
				t.Fatalf("requests = %d, want cached copy", env.requests.Load())
			}
		})
	}
}

func TestRefreshReplacesCachedRedirectURIs(t *testing.T) {
	env := startCIMDEnv(t)
	id := env.docURL("/oauth.json")
	redirectA := "https://client.example.com/a"
	redirectB := "https://client.example.com/b"
	env.handler.setBody(env.validDoc(id, redirectA, redirectB))
	res := env.resolverFor(Policy{
		Mode: ModeAllowlist,
		Allowlist: []AllowlistEntry{{
			URL:          id,
			RedirectURIs: []string{redirectA, redirectB},
		}},
	})
	first, err := res.Resolve(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if !first.AllowsRedirectURI(redirectA) || !first.AllowsRedirectURI(redirectB) {
		t.Fatalf("initial redirects = %v, want A and B", first.RedirectURIs)
	}

	env.clock.Advance(6 * time.Minute)
	env.handler.setBody(env.validDoc(id, redirectA))
	refreshed, err := res.Resolve(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if !refreshed.AllowsRedirectURI(redirectA) || refreshed.AllowsRedirectURI(redirectB) {
		t.Fatalf("refreshed redirects = %v, want only A", refreshed.RedirectURIs)
	}

	env.clock.Advance(6 * time.Minute)
	env.handler.setStatus(http.StatusBadGateway)
	stale, err := res.Resolve(context.Background(), id)
	if err != nil {
		t.Fatalf("transient failure discarded the refreshed copy: %v", err)
	}
	if !stale.AllowsRedirectURI(redirectA) {
		t.Fatal("stale copy lost redirect A")
	}
	if stale.AllowsRedirectURI(redirectB) {
		t.Fatal("removed redirect B survived through the stale-copy path")
	}
}

func TestCIMD05CacheHoldsAtMost1000Documents(t *testing.T) {
	env := startCIMDEnv(t)
	env.handler.byPath = map[string]string{}
	allow := make([]AllowlistEntry, 0, 1001)
	for i := 0; i < 1001; i++ {
		path := "/c/" + itoa(i) + ".json"
		id := env.docURL(path)
		env.handler.byPath[path] = env.validDoc(id)
		allow = append(allow, AllowlistEntry{URL: id, RedirectURIs: []string{"https://client.example.com/cb"}})
	}
	res := env.resolverFor(Policy{Mode: ModeAllowlist, Allowlist: allow})
	for i := 0; i < 1001; i++ {
		id := env.docURL("/c/" + itoa(i) + ".json")
		if _, err := res.Resolve(context.Background(), id); err != nil {
			t.Fatalf("resolve %s: %v", id, err)
		}
	}
	if res.cache.len() != 1000 {
		t.Fatalf("cache size = %d, want 1000", res.cache.len())
	}
	first := env.docURL("/c/0.json")
	if _, err := res.Resolve(context.Background(), first); err != nil {
		t.Fatal(err)
	}
	if env.requests.Load() != 1002 {
		t.Fatalf("requests = %d, want the least recently used document to be fetched again", env.requests.Load())
	}
}

func TestCIMD06ErrorsNotCachedAndTransientKeepsCopy(t *testing.T) {
	env := startCIMDEnv(t)
	id := env.docURL("/oauth.json")
	env.handler.setStatus(http.StatusNotFound)
	res := env.resolverFor(Policy{
		Mode: ModeAllowlist,
		Allowlist: []AllowlistEntry{{
			URL:          id,
			RedirectURIs: []string{"https://client.example.com/cb"},
		}},
	})
	if _, err := res.Resolve(context.Background(), id); err == nil {
		t.Fatal("404 document was accepted")
	}
	env.handler.setBody(env.validDoc(id))
	if _, err := res.Resolve(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	if env.requests.Load() != 2 {
		t.Fatalf("requests = %d, want the error not to be cached", env.requests.Load())
	}

	env.clock.Advance(6 * time.Minute)
	env.handler.setStatus(http.StatusBadGateway)
	got, err := res.Resolve(context.Background(), id)
	if err != nil {
		t.Fatalf("transient refresh failure discarded a valid copy: %v", err)
	}
	if got.ID != id {
		t.Fatalf("cached client_id = %q", got.ID)
	}

	env.clock.Advance(25 * time.Hour)
	if _, err := res.Resolve(context.Background(), id); err == nil {
		t.Fatal("copy stale for more than 24 hours was used")
	}
}

func TestCIMD06TimeoutRefreshKeepsCachedCopy(t *testing.T) {
	env := startCIMDEnv(t)
	id := env.docURL("/oauth.json")
	env.handler.setBody(env.validDoc(id))
	res := env.resolverFor(Policy{
		Mode: ModeAllowlist,
		Allowlist: []AllowlistEntry{{
			URL:          id,
			RedirectURIs: []string{"https://client.example.com/cb"},
		}},
	})
	if _, err := res.Resolve(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	env.clock.Advance(6 * time.Minute)
	env.handler.mu.Lock()
	env.handler.delay = 6 * time.Second
	env.handler.mu.Unlock()
	got, err := res.Resolve(context.Background(), id)
	if err != nil {
		t.Fatalf("timed out refresh discarded a valid copy: %v", err)
	}
	if got.ID != id {
		t.Fatalf("cached client_id = %q", got.ID)
	}
}

func TestCIMD07AllowlistRedirectMustBeListedForEntry(t *testing.T) {
	env := startCIMDEnv(t)
	id := env.docURL("/oauth.json")
	env.handler.setBody(env.validDoc(id, "http://127.0.0.1/callback", "https://client.example.com/cb"))
	res := env.resolverFor(Policy{
		Mode: ModeAllowlist,
		Allowlist: []AllowlistEntry{{
			URL:          id,
			RedirectURIs: []string{"http://127.0.0.1/callback"},
		}},
	})
	got := res.Authorize(context.Background(), id, "https://client.example.com/cb")
	if !got.ErrorPage || got.Location != "" {
		t.Fatalf("redirect URI only in the document was accepted: %+v", got)
	}
	ok := res.Authorize(context.Background(), id, "http://127.0.0.1:53124/callback")
	if ok.ErrorPage {
		t.Fatal("allowlisted loopback redirect URI was refused")
	}
}

func TestAuthorizeEmptyRedirectURIUsesSingleRegisteredURI(t *testing.T) {
	staticReg, err := NewRegistry([]Client{{
		ID:           "web-app",
		RedirectURIs: []string{"https://app.example.com/callback"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	staticRes, err := NewResolver(ResolverOptions{Static: staticReg, Policy: Policy{}})
	if err != nil {
		t.Fatal(err)
	}
	staticOne := staticRes.Authorize(context.Background(), "web-app", "")
	if staticOne.ErrorPage || staticOne.RedirectURI != "https://app.example.com/callback" {
		t.Fatalf("static client with one redirect URI refused a missing redirect_uri: %+v", staticOne)
	}

	multiReg, err := NewRegistry([]Client{{
		ID:           "multi-app",
		RedirectURIs: []string{"https://app.example.com/callback", "https://app.example.com/other"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	multiRes, err := NewResolver(ResolverOptions{Static: multiReg, Policy: Policy{}})
	if err != nil {
		t.Fatal(err)
	}
	staticMany := multiRes.Authorize(context.Background(), "multi-app", "")
	if !staticMany.ErrorPage || staticMany.Status != http.StatusBadRequest || staticMany.Location != "" {
		t.Fatalf("static client with two redirect URIs accepted a missing redirect_uri: %+v", staticMany)
	}

	env := startCIMDEnv(t)
	id := env.docURL("/oauth.json")
	env.handler.setBody(env.validDoc(id, "https://client.example.com/cb"))
	cimdOne := env.resolverFor(Policy{
		Mode: ModeAllowlist,
		Allowlist: []AllowlistEntry{{
			URL:          id,
			RedirectURIs: []string{"https://client.example.com/cb"},
		}},
	})
	got := cimdOne.Authorize(context.Background(), id, "")
	if got.ErrorPage || got.RedirectURI != "https://client.example.com/cb" {
		t.Fatalf("CIMD client with one redirect URI refused a missing redirect_uri: %+v", got)
	}

	env.handler.setBody(env.validDoc(id, "https://client.example.com/cb", "https://client.example.com/other"))
	cimdMany := env.resolverFor(Policy{
		Mode: ModeAllowlist,
		Allowlist: []AllowlistEntry{{
			URL:          id,
			RedirectURIs: []string{"https://client.example.com/cb", "https://client.example.com/other"},
		}},
	})
	refused := cimdMany.Authorize(context.Background(), id, "")
	if !refused.ErrorPage || refused.Status != http.StatusBadRequest || refused.Location != "" {
		t.Fatalf("CIMD client with two redirect URIs accepted a missing redirect_uri: %+v", refused)
	}
}

func TestEmptyCIMDModeRefused(t *testing.T) {
	err := ValidatePolicy(Policy{Mode: "", ModeSet: true})
	if err == nil {
		t.Fatal("explicitly empty cimd.mode was accepted")
	}
	if !strings.Contains(err.Error(), "cimd.mode") {
		t.Fatalf("err = %v, want cimd.mode", err)
	}
	if err := ValidatePolicy(Policy{}); err != nil {
		t.Fatalf("absent cimd.mode was refused: %v", err)
	}
}

func TestCIMD08DefaultModeAllowlist(t *testing.T) {
	env := startCIMDEnv(t)
	id := env.docURL("/oauth.json")
	env.handler.setBody(env.validDoc(id))
	res := env.resolverFor(Policy{})
	got := res.Authorize(context.Background(), id, "https://client.example.com/cb")
	if !got.ErrorPage || got.Status != http.StatusBadRequest || got.Location != "" {
		t.Fatalf("default allowlist accepted an unlisted CIMD URL: %+v", got)
	}
	if env.requests.Load() != 0 {
		t.Fatalf("unlisted URL was fetched %d times", env.requests.Load())
	}
}

func TestCIMD09PatternModeHostMatching(t *testing.T) {
	env := startCIMDEnv(t)
	env.resolver.set("client.example.org", testPublicV4)
	env.resolver.set("evilexample.com", testPublicV4)
	id := env.docURL("/oauth.json")
	env.handler.setBody(env.validDoc(id))
	res := env.resolverFor(Policy{Mode: ModePattern, Patterns: []string{"*.example.com"}})
	got := res.Authorize(context.Background(), id, "https://client.example.com/cb")
	if got.ErrorPage {
		t.Fatal("pattern *.example.com refused client.example.com")
	}

	org := env.hostURL("client.example.org", "/oauth.json")
	if refused := res.Authorize(context.Background(), org, "https://client.example.com/cb"); !refused.ErrorPage {
		t.Fatal("client.example.org matched *.example.com")
	}
	evil := env.hostURL("evilexample.com", "/oauth.json")
	if refused := res.Authorize(context.Background(), evil, "https://client.example.com/cb"); !refused.ErrorPage {
		t.Fatal("evilexample.com matched *.example.com")
	}
}

func TestCIMD09BareStarPatternRefused(t *testing.T) {
	err := ValidatePolicy(Policy{Mode: ModePattern, Patterns: []string{"*"}})
	if err == nil {
		t.Fatal("bare * pattern was accepted")
	}
	if !strings.Contains(err.Error(), "cimd.patterns") {
		t.Fatalf("err = %v, want cimd.patterns", err)
	}
}

func TestCIMD09PatternRefusesHostConfusion(t *testing.T) {
	cases := []string{
		"https://user:pass@client.example.com/oauth.json",
		"https://example.com.evil.test/oauth.json",
		"https://client.example.com./oauth.json",
		"https://CLIENT.example.com/oauth.json",
	}
	policy := Policy{Mode: ModePattern, Patterns: []string{"*.example.com"}}
	for _, raw := range cases {
		if policy.allowsURL(raw) && raw != "https://CLIENT.example.com/oauth.json" {
			t.Errorf("confused host %q was allowed", raw)
		}
	}
	if policy.allowsURL("https://example.com.evil.test/oauth.json") {
		t.Fatal("suffix trick example.com.evil.test was allowed")
	}
	if policy.allowsURL("https://client.example.com./oauth.json") {
		t.Fatal("trailing-dot host was allowed")
	}
	if err := validateHostPattern("*.example.com"); err != nil {
		t.Fatal(err)
	}
	if err := validateHostPattern("*example.com"); err == nil {
		t.Fatal("unanchored pattern was accepted")
	}
}

func TestCIMD10UnknownURLNeverRedirects(t *testing.T) {
	env := startCIMDEnv(t)
	id := env.hostURL("evil.example.net", "/oauth.json")
	res := env.resolverFor(Policy{Mode: ModeAllowlist})
	got := res.Authorize(context.Background(), id, "https://evil.example.net/cb")
	if got.Status != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", got.Status)
	}
	if got.Location != "" {
		t.Fatalf("Location = %q, want empty", got.Location)
	}
	if !got.ErrorPage {
		t.Fatal("unknown CIMD URL did not produce an error page")
	}
}

func TestCIMD11UnknownModeRefused(t *testing.T) {
	err := ValidatePolicy(Policy{Mode: "open"})
	if err == nil {
		t.Fatal("cimd.mode open was accepted")
	}
	if !strings.Contains(err.Error(), "cimd.mode") {
		t.Fatalf("err = %v, want cimd.mode", err)
	}
}

func TestCIMD12LogoURIIgnored(t *testing.T) {
	env := startCIMDEnv(t)
	var logoHits atomic.Int32
	logo := env.startExtra(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		logoHits.Add(1)
	}))
	_, logoPort, err := net.SplitHostPort(logo.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	env.resolver.set("logo.example.com", testPublicV4)
	env.dial.byPort[logoPort] = logo.Listener.Addr().String()

	id := env.docURL("/oauth.json")
	doc := map[string]any{
		"client_id":      id,
		"redirect_uris":  []string{"https://client.example.com/cb"},
		"logo_uri":       "https://logo.example.com:" + logoPort + "/l.png",
		"client_name":    "Example Client",
		"response_types": []string{"code"},
	}
	body, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	env.handler.setBody(string(body))
	res := env.resolverFor(Policy{
		Mode: ModeAllowlist,
		Allowlist: []AllowlistEntry{{
			URL:          id,
			RedirectURIs: []string{"https://client.example.com/cb"},
		}},
	})
	client, err := res.Resolve(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	page := consentPage(client)
	if strings.Contains(page, "logo.example.com") || strings.Contains(page, "<img") {
		t.Fatalf("consent page displayed a logo: %s", page)
	}
	if ConsentLogoURI(client) != "" {
		t.Fatal("CIMD client supplied a logo URI")
	}
	if logoHits.Load() != 0 {
		t.Fatalf("logo host received %d requests", logoHits.Load())
	}
	if env.resolver.lookedUp("logo.example.com") {
		t.Fatal("logo host was resolved")
	}
}

func TestCIMD13MetadataAdvertisesCIMD(t *testing.T) {
	meta := AuthorizationServerMetadata()
	if meta["client_id_metadata_document_supported"] != true {
		t.Fatalf("metadata = %v", meta)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(AuthorizationServerMetadata())
	}))
	t.Cleanup(srv.Close)
	for _, path := range []string{"/.well-known/oauth-authorization-server", "/.well-known/openid-configuration"} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		var got map[string]any
		if err := json.Unmarshal(body, &got); err != nil {
			t.Fatal(err)
		}
		if got["client_id_metadata_document_supported"] != true {
			t.Fatalf("%s metadata = %v", path, got)
		}
	}
}

func TestCIMD15PolicyCheckedBeforeFetch(t *testing.T) {
	env := startCIMDEnv(t)
	env.resolver.set("evil.example.net", testPublicV4)
	id := env.hostURL("evil.example.net", "/oauth.json")
	res := env.resolverFor(Policy{Mode: ModeAllowlist})
	got := res.Authorize(context.Background(), id, "https://evil.example.net/cb")
	if !got.ErrorPage {
		t.Fatal("unknown CIMD URL was accepted")
	}
	if env.requests.Load() != 0 {
		t.Fatalf("evil host received %d requests", env.requests.Load())
	}
	if env.lookups.Load() != 0 {
		t.Fatalf("resolver was called %d times", env.lookups.Load())
	}
	if env.resolver.lookedUp("evil.example.net") {
		t.Fatal("evil.example.net was resolved")
	}
}

func TestCIMD14StaticClientsUnchangedThroughResolver(t *testing.T) {
	reg, err := NewRegistry([]Client{{
		ID:           "web-app",
		RedirectURIs: []string{"https://app.example.com/callback"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	res, err := NewResolver(ResolverOptions{Static: reg, Policy: Policy{}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := res.Resolve(context.Background(), "web-app")
	if err != nil {
		t.Fatal(err)
	}
	if !got.PreApproved {
		t.Fatal("static client was not pre-approved")
	}
	if !got.AllowsRedirectURI("https://app.example.com/callback") {
		t.Fatal("static redirect URI matching changed")
	}
	if got.AllowsRedirectURI("https://app.example.com/callback/") {
		t.Fatal("static redirect URI matching accepted a trailing slash")
	}
}

func TestCIMDClientsAreNeverPreApprovedOrConfidential(t *testing.T) {
	env := startCIMDEnv(t)
	id := env.docURL("/oauth.json")
	env.handler.setBody(env.validDoc(id))
	res := env.resolverFor(Policy{
		Mode: ModeAllowlist,
		Allowlist: []AllowlistEntry{{
			URL:          id,
			RedirectURIs: []string{"https://client.example.com/cb"},
		}},
	})
	got, err := res.Resolve(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if got.PreApproved {
		t.Fatal("CIMD client was pre-approved")
	}
	if got.Confidential || got.Secret != "" || got.CheckSecret("s3cr3t-value") {
		t.Fatal("CIMD client was treated as confidential")
	}
}

func TestCIMDInvalidDocumentIsNotCached(t *testing.T) {
	env := startCIMDEnv(t)
	id := env.docURL("/oauth.json")
	env.handler.setBody(env.validDoc(env.docURL("/other.json")))
	res := env.resolverFor(Policy{
		Mode: ModeAllowlist,
		Allowlist: []AllowlistEntry{{
			URL:          id,
			RedirectURIs: []string{"https://client.example.com/cb"},
		}},
	})
	if _, err := res.Resolve(context.Background(), id); err == nil {
		t.Fatal("mismatched document was accepted")
	}
	env.handler.setBody(env.validDoc(id))
	if _, err := res.Resolve(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	if env.requests.Load() != 2 {
		t.Fatalf("requests = %d, want invalid document not to be cached", env.requests.Load())
	}
}

func asResolveError(err error, dest **ResolveError) bool {
	if err == nil {
		return false
	}
	e, ok := err.(*ResolveError)
	if !ok {
		return false
	}
	*dest = e
	return true
}

func consentPage(c Client) string {
	page := "<html><body><p>" + c.Name + "</p>"
	if logo := ConsentLogoURI(c); logo != "" {
		page += `<img src="` + logo + `">`
	}
	page += "</body></html>"
	return page
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
