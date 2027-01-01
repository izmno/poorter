// Package clients resolves static clients, Client ID Metadata Documents and
// dynamically registered clients, and matches redirect URIs.
package clients

import (
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// Client is a resolved OAuth client.
// Secret holds the confidential-client secret in memory only and must never
// be written to logs or error messages.
type Client struct {
	ID                     string
	RedirectURIs           []string
	Confidential           bool
	SecretEnv              string
	Secret                 string
	PreApproved            bool
	Name                   string
	GrantTypes             []string
	ResponseTypes          []string
	PostLogoutRedirectURIs []string
	CIMD                   bool
	Registered             bool
	// KeyMaterial is the canonical public key material from a CIMD document.
	// Version 1 refuses jwks and jwks_uri, so this is empty for current clients.
	KeyMaterial string
}

// Registry is the set of static clients fixed at startup.
type Registry struct {
	byID map[string]Client
}

// Error is a static-client validation failure. Messages name the client and
// never include a secret value.
type Error struct {
	msg string
}

func (e *Error) Error() string {
	return e.msg
}

func clientErrorf(format string, args ...any) *Error {
	return &Error{msg: fmt.Sprintf(format, args...)}
}

// NewRegistry validates static clients and returns a lookup table.
// Every static client is marked pre-approved.
func NewRegistry(list []Client) (*Registry, error) {
	if err := ValidateStatic(list); err != nil {
		return nil, err
	}
	if err := CheckConfidentialSecrets(list); err != nil {
		return nil, err
	}
	reg := &Registry{byID: make(map[string]Client, len(list))}
	for _, c := range list {
		c.PreApproved = true
		if len(c.GrantTypes) == 0 {
			c.GrantTypes = DefaultGrantTypes()
		}
		reg.byID[c.ID] = cloneClient(c)
	}
	return reg, nil
}

// Lookup returns the static client with the exact client_id.
func (r *Registry) Lookup(clientID string) (Client, bool) {
	if r == nil {
		return Client{}, false
	}
	c, ok := r.byID[clientID]
	if !ok {
		return Client{}, false
	}
	return cloneClient(c), true
}

// ValidateStatic checks client ids, redirect URIs and confidential secret
// references. Secret values are not inspected here.
func ValidateStatic(list []Client) error {
	seen := make(map[string]struct{}, len(list))
	for i, c := range list {
		if strings.TrimSpace(c.ID) == "" {
			return clientErrorf("clients[%d] is missing client_id", i)
		}
		if c.ID != strings.TrimSpace(c.ID) {
			return clientErrorf("client_id %q has leading or trailing whitespace", c.ID)
		}
		if reservedHTTPSClientID(c.ID) {
			return clientErrorf("client_id %q is reserved for client metadata document resolution", c.ID)
		}
		if _, dup := seen[c.ID]; dup {
			return clientErrorf("duplicate client_id %q", c.ID)
		}
		seen[c.ID] = struct{}{}
		if len(c.RedirectURIs) == 0 {
			return clientErrorf("client %q has no redirect URI", c.ID)
		}
		for _, uri := range c.RedirectURIs {
			if err := ValidateRedirectURI(uri); err != nil {
				return invalidRedirectError(c.ID, uri, err)
			}
		}
		for _, uri := range c.PostLogoutRedirectURIs {
			if err := ValidateRedirectURI(uri); err != nil {
				return invalidRedirectError(c.ID, uri, err)
			}
		}
		if c.Confidential && c.SecretEnv == "" {
			return clientErrorf("confidential client %q has no secret reference", c.ID)
		}
	}
	return nil
}

func invalidRedirectError(clientID, uri string, err error) error {
	if redirectURIHasUserinfo(uri) {
		return clientErrorf("client %q has invalid redirect URI: %s", clientID, err.Error())
	}
	return clientErrorf("client %q has invalid redirect URI %q: %s", clientID, uri, err.Error())
}

func redirectURIHasUserinfo(raw string) bool {
	u, err := url.Parse(raw)
	if err == nil && u.User != nil {
		return true
	}
	rest := raw
	if i := strings.Index(raw, "://"); i >= 0 {
		rest = raw[i+3:]
	}
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	return strings.Contains(rest, "@")
}

// CheckConfidentialSecrets reports a confidential client whose secret is
// missing after environment resolution. The error names the client and never
// includes the secret.
func CheckConfidentialSecrets(list []Client) error {
	for _, c := range list {
		if !c.Confidential {
			continue
		}
		if c.SecretEnv == "" {
			return clientErrorf("confidential client %q has no secret reference", c.ID)
		}
		if c.Secret == "" {
			return clientErrorf("confidential client %q secret environment variable %q is unset or empty", c.ID, c.SecretEnv)
		}
	}
	return nil
}

// ParseAbsoluteURL applies the shared absolute-URL checks: a parseable
// absolute URL with a host, and no userinfo or fragment.
func ParseAbsoluteURL(value string) (*url.URL, bool) {
	if value == "" || strings.Contains(value, "#") {
		return nil, false
	}
	u, err := url.Parse(value)
	if err != nil || !u.IsAbs() || u.Host == "" || u.Opaque != "" {
		return nil, false
	}
	if u.User != nil || u.Fragment != "" {
		return nil, false
	}
	return u, true
}

// ValidateRedirectURI accepts an absolute https URI, or an http URI whose
// host is a loopback name. Fragments, userinfo, and invalid ports are refused.
func ValidateRedirectURI(raw string) error {
	if raw == "" {
		return clientErrorf("redirect URI is invalid")
	}
	if strings.Contains(raw, "#") {
		return clientErrorf("redirect URI must not contain a fragment")
	}
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.Host == "" || u.Opaque != "" {
		return clientErrorf("redirect URI is invalid")
	}
	if u.User != nil {
		return clientErrorf("redirect URI must not contain userinfo")
	}
	if u.Fragment != "" {
		return clientErrorf("redirect URI must not contain a fragment")
	}
	if err := validateRedirectHost(u); err != nil {
		return err
	}
	if err := validateRedirectPort(u); err != nil {
		return err
	}
	if hasDotPathSegment(u) {
		return clientErrorf("redirect URI must not contain . or .. path segments")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if isLoopbackHTTPURL(u) {
			return nil
		}
		return clientErrorf("http redirect URI host must be a loopback address")
	default:
		return clientErrorf("redirect URI must use https or loopback http")
	}
}

func validateRedirectHost(u *url.URL) error {
	if u.User != nil {
		return clientErrorf("redirect URI must not contain userinfo")
	}
	if _, err := canonicalHost(u.Hostname()); err != nil {
		return clientErrorf("redirect URI host is invalid")
	}
	return nil
}

func reservedHTTPSClientID(id string) bool {
	u, err := url.Parse(strings.TrimSpace(id))
	if err != nil || !u.IsAbs() {
		return false
	}
	return strings.EqualFold(u.Scheme, "https")
}

func hasDotPathSegment(u *url.URL) bool {
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	for _, seg := range strings.Split(u.EscapedPath(), "/") {
		decoded, err := url.PathUnescape(seg)
		if err != nil {
			decoded = seg
		}
		if decoded == "." || decoded == ".." {
			return true
		}
	}
	return false
}

func validateRedirectPort(u *url.URL) error {
	if strings.HasSuffix(u.Host, ":") {
		return clientErrorf("redirect URI has an empty port")
	}
	port := u.Port()
	if port == "" {
		return nil
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		return clientErrorf("redirect URI port is invalid")
	}
	if n < 1 || n > 65535 {
		return clientErrorf("redirect URI port is out of range")
	}
	return nil
}

// IsLoopbackHost reports whether host is localhost, 127.0.0.1 or ::1.
func IsLoopbackHost(host string) bool {
	switch host {
	case "localhost", "127.0.0.1", "::1":
		return true
	default:
		return false
	}
}

func isLoopbackHTTPURL(u *url.URL) bool {
	if u.Scheme != "http" || !IsLoopbackHost(u.Hostname()) {
		return false
	}
	return loopbackHostKey(u) != ""
}

func loopbackHostKey(u *url.URL) string {
	host := u.Host
	if h, _, err := net.SplitHostPort(u.Host); err == nil {
		host = h
		if strings.Contains(h, ":") {
			host = "[" + h + "]"
		}
	} else if strings.HasSuffix(u.Host, ":") {
		host = strings.TrimSuffix(u.Host, ":")
	}
	switch u.Hostname() {
	case "localhost":
		if host == "localhost" {
			return host
		}
	case "127.0.0.1":
		if host == "127.0.0.1" {
			return host
		}
	case "::1":
		if host == "[::1]" {
			return host
		}
	}
	return ""
}

// MatchRedirectURI reports whether requested is allowed for registered.
// Both URIs must be valid. Matching is exact, except that the port of an
// http loopback URI is ignored.
func MatchRedirectURI(registered, requested string) bool {
	if ValidateRedirectURI(registered) != nil || ValidateRedirectURI(requested) != nil {
		return false
	}
	if registered == requested {
		return true
	}
	return loopbackHTTPEqualIgnoringPort(registered, requested)
}

// DefaultGrantTypes is the grant list used when a client has none recorded.
func DefaultGrantTypes() []string {
	return []string{"authorization_code", "refresh_token"}
}

// AllowsGrant reports whether the client may use grant. An empty grant list
// means the default list: authorization_code and refresh_token.
func (c Client) AllowsGrant(grant string) bool {
	grants := c.GrantTypes
	if len(grants) == 0 {
		grants = DefaultGrantTypes()
	}
	for _, item := range grants {
		if item == grant {
			return true
		}
	}
	return false
}

// AllowsRedirectURI reports whether requested matches one of the client's
// registered redirect URIs.
func (c Client) AllowsRedirectURI(requested string) bool {
	for _, registered := range c.RedirectURIs {
		if MatchRedirectURI(registered, requested) {
			return true
		}
	}
	return false
}

// AllowsPostLogoutRedirectURI reports whether requested exactly matches one
// of the client's registered post-logout redirect URIs.
func (c Client) AllowsPostLogoutRedirectURI(requested string) bool {
	if requested == "" || ValidateRedirectURI(requested) != nil {
		return false
	}
	for _, registered := range c.PostLogoutRedirectURIs {
		if registered == requested && ValidateRedirectURI(registered) == nil {
			return true
		}
	}
	return false
}

// CheckSecret compares a presented secret with the configured secret in
// constant time. Public clients never authenticate with a secret.
func (c Client) CheckSecret(presented string) bool {
	if !c.Confidential {
		return false
	}
	return SecretEqual(c.Secret, presented)
}

// SecretEqual compares two secrets in constant time. Empty values never match.
func SecretEqual(configured, presented string) bool {
	sumConfigured := sha256.Sum256([]byte(configured))
	sumPresented := sha256.Sum256([]byte(presented))
	equal := subtle.ConstantTimeCompare(sumConfigured[:], sumPresented[:]) == 1
	nonEmpty := subtle.ConstantTimeEq(int32(len(configured)), 0) == 0
	presentedNonEmpty := subtle.ConstantTimeEq(int32(len(presented)), 0) == 0
	return equal && nonEmpty && presentedNonEmpty
}

func cloneClient(c Client) Client {
	out := c
	out.RedirectURIs = append([]string(nil), c.RedirectURIs...)
	out.GrantTypes = append([]string(nil), c.GrantTypes...)
	out.ResponseTypes = append([]string(nil), c.ResponseTypes...)
	out.PostLogoutRedirectURIs = append([]string(nil), c.PostLogoutRedirectURIs...)
	return out
}

func loopbackHTTPEqualIgnoringPort(registered, requested string) bool {
	ru, err := url.Parse(registered)
	if err != nil {
		return false
	}
	qu, err := url.Parse(requested)
	if err != nil {
		return false
	}
	if !isLoopbackHTTPURL(ru) || !isLoopbackHTTPURL(qu) {
		return false
	}
	if ru.Scheme != qu.Scheme {
		return false
	}
	if loopbackHostKey(ru) != loopbackHostKey(qu) {
		return false
	}
	if ru.EscapedPath() != qu.EscapedPath() {
		return false
	}
	if ru.RawQuery != qu.RawQuery || ru.ForceQuery != qu.ForceQuery {
		return false
	}
	return true
}
