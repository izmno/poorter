package consent

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"strings"

	"github.com/izmno/poorter/internal/clients"
)

// Fingerprint returns a value derived from a CIMD client's redirect URIs and
// key material. The value is equal only when both are unchanged.
func Fingerprint(client clients.Client) string {
	var b strings.Builder
	b.WriteString("redirect_uris\n")
	for _, uri := range client.RedirectURIs {
		b.WriteString(uri)
		b.WriteByte('\n')
	}
	b.WriteString("key_material\n")
	b.WriteString(client.KeyMaterial)
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

// FingerprintChanged reports whether the stored last-consent fingerprint
// differs from the fingerprint of the client's current document. A missing
// stored fingerprint counts as changed.
func FingerprintChanged(stored, current string) bool {
	return stored == "" || stored != current
}

// RequiresConsent reports whether the consent page must be shown.
// Pre-approved static clients skip consent. Consent is not remembered, so
// every other client sees the page. A CIMD fingerprint change also requires
// consent, including after remembering is added later.
func RequiresConsent(client clients.Client, storedFingerprint string) bool {
	if client.PreApproved {
		return false
	}
	if isCIMDClient(client) && FingerprintChanged(storedFingerprint, Fingerprint(client)) {
		return true
	}
	return true
}

func isCIMDClient(client clients.Client) bool {
	return client.CIMD || clients.IsCIMDClientID(client.ID)
}

func clientIDHost(clientID string) string {
	if !clients.IsCIMDClientID(clientID) {
		return ""
	}
	return displayHost(clientID)
}

func redirectHost(redirectURI string) string {
	return displayHost(redirectURI)
}

func displayHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return ""
	}
	port := u.Port()
	if port == "" || port == defaultPort(u.Scheme) {
		if strings.Contains(host, ":") {
			return "[" + host + "]"
		}
		return host
	}
	if strings.Contains(host, ":") {
		return "[" + host + "]:" + port
	}
	return host + ":" + port
}

func defaultPort(scheme string) string {
	switch strings.ToLower(scheme) {
	case "https":
		return "443"
	case "http":
		return "80"
	default:
		return ""
	}
}
