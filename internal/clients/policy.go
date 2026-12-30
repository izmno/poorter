package clients

import (
	"net"
	"net/url"
	"strings"
	"unicode"

	"github.com/izmno/poorter/internal/fetch"
)

const (
	// ModeAllowlist accepts only exact configured CIMD URLs.
	ModeAllowlist = "allowlist"
	// ModePattern accepts CIMD URLs whose host matches a configured pattern.
	ModePattern = "pattern"
)

// AllowlistEntry is one exact CIMD URL and the redirect URIs that URL may use.
type AllowlistEntry struct {
	URL          string
	RedirectURIs []string
}

// Policy is the operator CIMD policy. An empty Mode means allowlist unless
// ModeSet is true, which records that cimd.mode was present in config.
type Policy struct {
	Mode      string
	ModeSet   bool
	Allowlist []AllowlistEntry
	Patterns  []string
}

// NormalizePolicy applies the default mode and copies policy slices.
func NormalizePolicy(p Policy) Policy {
	out := Policy{
		Mode:      p.Mode,
		ModeSet:   p.ModeSet,
		Allowlist: make([]AllowlistEntry, len(p.Allowlist)),
		Patterns:  append([]string(nil), p.Patterns...),
	}
	if strings.TrimSpace(out.Mode) == "" && !out.ModeSet {
		out.Mode = ModeAllowlist
	}
	for i, entry := range p.Allowlist {
		out.Allowlist[i] = AllowlistEntry{
			URL:          entry.URL,
			RedirectURIs: append([]string(nil), entry.RedirectURIs...),
		}
	}
	return out
}

// ValidatePolicy checks cimd.mode, allowlist entries, and host patterns.
// Errors name the setting.
func ValidatePolicy(p Policy) error {
	p = NormalizePolicy(p)
	if strings.TrimSpace(p.Mode) == "" {
		return clientErrorf("invalid value for key %q", "cimd.mode")
	}
	switch p.Mode {
	case ModeAllowlist, ModePattern:
	default:
		return clientErrorf("invalid value for key %q", "cimd.mode")
	}
	seenURL := map[string]struct{}{}
	for i, entry := range p.Allowlist {
		if err := validateCIMDURL(entry.URL); err != nil {
			return clientErrorf("cimd.allowlist[%d].url is invalid", i)
		}
		if _, dup := seenURL[entry.URL]; dup {
			return clientErrorf("cimd.allowlist[%d].url is duplicated", i)
		}
		seenURL[entry.URL] = struct{}{}
		if len(entry.RedirectURIs) == 0 {
			return clientErrorf("cimd.allowlist[%d] has no redirect URI", i)
		}
		for _, uri := range entry.RedirectURIs {
			if err := ValidateRedirectURI(uri); err != nil {
				if redirectURIHasUserinfo(uri) {
					return clientErrorf("cimd.allowlist[%d] has invalid redirect URI: %s", i, err.Error())
				}
				return clientErrorf("cimd.allowlist[%d] has invalid redirect URI %q: %s", i, uri, err.Error())
			}
		}
	}
	for i, pattern := range p.Patterns {
		if err := validateHostPattern(pattern); err != nil {
			return clientErrorf("cimd.patterns[%d]: %s", i, err.Error())
		}
	}
	if p.Mode == ModePattern && len(p.Patterns) == 0 {
		return clientErrorf("cimd.patterns is empty")
	}
	return nil
}

// IsCIMDClientID reports whether clientID is a CIMD URL. Comparison uses the
// plain prefix https:// and does not normalize the identifier.
func IsCIMDClientID(clientID string) bool {
	return strings.HasPrefix(clientID, "https://")
}

func validateCIMDURL(raw string) error {
	if !IsCIMDClientID(raw) {
		return clientErrorf("CIMD URL is invalid")
	}
	if err := fetch.CheckURL(raw); err != nil {
		return clientErrorf("CIMD URL is invalid")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return clientErrorf("CIMD URL is invalid")
	}
	if _, err := canonicalHost(u.Hostname()); err != nil {
		return err
	}
	return nil
}

func validateHostPattern(pattern string) error {
	if pattern == "" || pattern != strings.TrimSpace(pattern) {
		return clientErrorf("pattern is invalid")
	}
	if pattern == "*" {
		return clientErrorf("bare * pattern is refused")
	}
	if strings.ContainsAny(pattern, "/:@?#[]") {
		return clientErrorf("pattern is invalid")
	}
	host := pattern
	wildcard := false
	if strings.HasPrefix(pattern, "*.") {
		wildcard = true
		host = strings.TrimPrefix(pattern, "*.")
	} else if strings.Contains(pattern, "*") {
		return clientErrorf("pattern must be anchored")
	}
	canon, err := canonicalHost(host)
	if err != nil {
		return clientErrorf("pattern is invalid")
	}
	if canon != host && strings.ToLower(host) != canon {
		return clientErrorf("pattern is invalid")
	}
	if wildcard && !strings.Contains(canon, ".") {
		return clientErrorf("pattern is invalid")
	}
	if net.ParseIP(canon) != nil {
		return clientErrorf("pattern is invalid")
	}
	return nil
}

func canonicalHost(host string) (string, error) {
	if host == "" {
		return "", clientErrorf("host is invalid")
	}
	if strings.HasSuffix(host, ".") {
		return "", clientErrorf("host is invalid")
	}
	for _, r := range host {
		if r > unicode.MaxASCII {
			return "", clientErrorf("host is invalid")
		}
	}
	lower := strings.ToLower(host)
	if strings.Contains(lower, "..") || strings.HasPrefix(lower, ".") || strings.HasSuffix(lower, ".") {
		return "", clientErrorf("host is invalid")
	}
	if ip := net.ParseIP(lower); ip != nil {
		return lower, nil
	}
	for _, label := range strings.Split(lower, ".") {
		if label == "" || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return "", clientErrorf("host is invalid")
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return "", clientErrorf("host is invalid")
			}
		}
	}
	return lower, nil
}

func (p Policy) allowsURL(raw string) bool {
	p = NormalizePolicy(p)
	if err := validateCIMDURL(raw); err != nil {
		return false
	}
	switch p.Mode {
	case ModeAllowlist:
		_, ok := p.allowlistEntry(raw)
		return ok
	case ModePattern:
		u, err := url.Parse(raw)
		if err != nil {
			return false
		}
		host, err := canonicalHost(u.Hostname())
		if err != nil {
			return false
		}
		for _, pattern := range p.Patterns {
			if hostMatchesPattern(host, pattern) {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func (p Policy) allowlistEntry(raw string) (AllowlistEntry, bool) {
	for _, entry := range p.Allowlist {
		if entry.URL == raw {
			return entry, true
		}
	}
	return AllowlistEntry{}, false
}

func hostMatchesPattern(host, pattern string) bool {
	canonPattern := pattern
	wildcard := false
	if strings.HasPrefix(pattern, "*.") {
		wildcard = true
		canonPattern = strings.TrimPrefix(pattern, "*.")
	}
	canon, err := canonicalHost(canonPattern)
	if err != nil {
		return false
	}
	if !wildcard {
		return host == canon
	}
	suffix := "." + canon
	if !strings.HasSuffix(host, suffix) {
		return false
	}
	prefix := strings.TrimSuffix(host, suffix)
	return prefix != "" && !strings.Contains(prefix, "..")
}
