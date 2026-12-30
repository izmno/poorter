// Package clients resolves static clients and matches redirect URIs.
package clients

import (
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"net"
	"net/url"
	"strings"
)

// Client is a static client loaded from configuration.
// Secret holds the confidential-client secret in memory only and must never
// be written to logs or error messages.
type Client struct {
	ID           string
	RedirectURIs []string
	Confidential bool
	SecretEnv    string
	Secret       string
	PreApproved  bool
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
	reg := &Registry{byID: make(map[string]Client, len(list))}
	for _, c := range list {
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
		if _, dup := seen[c.ID]; dup {
			return clientErrorf("duplicate client_id %q", c.ID)
		}
		seen[c.ID] = struct{}{}
		if len(c.RedirectURIs) == 0 {
			return clientErrorf("client %q has no redirect URI", c.ID)
		}
		for _, uri := range c.RedirectURIs {
			if err := ValidateRedirectURI(uri); err != nil {
				return clientErrorf("client %q has invalid redirect URI %q", c.ID, uri)
			}
		}
		if c.Confidential && c.SecretEnv == "" {
			return clientErrorf("confidential client %q has no secret reference", c.ID)
		}
	}
	return nil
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
			return clientErrorf("confidential client %q secret environment variable is unset or empty", c.ID)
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
// host is a loopback name. Fragments are refused.
func ValidateRedirectURI(raw string) error {
	u, ok := ParseAbsoluteURL(raw)
	if !ok {
		return clientErrorf("invalid redirect URI")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if IsLoopbackHost(u.Hostname()) {
			return nil
		}
	}
	return clientErrorf("invalid redirect URI")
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

// MatchRedirectURI reports whether requested is allowed for registered.
// Matching is exact, except that the port of an http loopback URI is ignored.
func MatchRedirectURI(registered, requested string) bool {
	if registered == requested {
		return registered != "" && !strings.Contains(requested, "#")
	}
	return loopbackHTTPEqualIgnoringPort(registered, requested)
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
	out.PreApproved = true
	return out
}

func loopbackHTTPEqualIgnoringPort(registered, requested string) bool {
	regHost, regRest, ok := splitLoopbackHTTP(registered)
	if !ok {
		return false
	}
	reqHost, reqRest, ok := splitLoopbackHTTP(requested)
	if !ok {
		return false
	}
	return regHost == reqHost && regRest == reqRest
}

func splitLoopbackHTTP(raw string) (host, rest string, ok bool) {
	if !strings.HasPrefix(raw, "http://") || strings.Contains(raw, "#") {
		return "", "", false
	}
	remainder := raw[len("http://"):]
	if remainder == "" || strings.Contains(remainder, "@") {
		return "", "", false
	}
	hostport := remainder
	suffix := ""
	if i := strings.IndexAny(remainder, "/?"); i >= 0 {
		hostport = remainder[:i]
		suffix = remainder[i:]
	}
	if hostport == "" {
		return "", "", false
	}
	host = hostport
	if h, port, err := net.SplitHostPort(hostport); err == nil {
		if port == "" {
			return "", "", false
		}
		host = h
	} else if strings.HasPrefix(hostport, "[") && strings.HasSuffix(hostport, "]") {
		host = strings.TrimSuffix(strings.TrimPrefix(hostport, "["), "]")
	}
	if !IsLoopbackHost(host) {
		return "", "", false
	}
	return host, suffix, true
}
