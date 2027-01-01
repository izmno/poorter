package clients

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

var (
	supportedGrantTypes    = []string{"authorization_code", "refresh_token"}
	supportedResponseTypes = []string{"code"}
	defaultGrantTypes      = []string{"authorization_code"}
	defaultResponseTypes   = []string{"code"}
)

var sharedSecretAuthMethods = map[string]struct{}{
	"client_secret_basic": {},
	"client_secret_post":  {},
	"client_secret_jwt":   {},
}

var refusedDocumentKeys = map[string]struct{}{
	"client_secret":            {},
	"client_secret_expires_at": {},
	"jwks":                     {},
	"jwks_uri":                 {},
	"private_key":              {},
	"private_key_jwt":          {},
}

// DocumentError is a CIMD document validation failure. The message never
// includes the document body or a secret value.
type DocumentError struct {
	msg           string
	invalidClient bool
}

func (e *DocumentError) Error() string {
	return e.msg
}

func (e *DocumentError) InvalidClient() bool {
	return e != nil && e.invalidClient
}

func documentErrorf(format string, args ...any) *DocumentError {
	return &DocumentError{msg: fmt.Sprintf(format, args...)}
}

func invalidClientDocument(format string, args ...any) *DocumentError {
	return &DocumentError{msg: fmt.Sprintf(format, args...), invalidClient: true}
}

func parseMetadataDocument(fetchedURL string, body []byte) (Client, error) {
	body = bytes.TrimSpace(body)
	if len(body) == 0 {
		return Client{}, documentErrorf("metadata document is empty")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var raw map[string]json.RawMessage
	if err := dec.Decode(&raw); err != nil {
		return Client{}, documentErrorf("metadata document is not a JSON object")
	}
	if dec.More() {
		return Client{}, documentErrorf("metadata document has trailing data")
	}
	if raw == nil {
		return Client{}, documentErrorf("metadata document is not a JSON object")
	}
	if err := refuseForbiddenFields(body); err != nil {
		return Client{}, err
	}
	if err := refusePrivateKeyMaterial(raw); err != nil {
		return Client{}, err
	}

	clientID, err := requiredString(raw, "client_id")
	if err != nil {
		return Client{}, err
	}
	if clientID != fetchedURL {
		return Client{}, documentErrorf("metadata document client_id does not equal the fetched URL")
	}

	redirects, err := requiredStringList(raw, "redirect_uris")
	if err != nil {
		return Client{}, err
	}
	if len(redirects) == 0 {
		return Client{}, documentErrorf("metadata document has no redirect URI")
	}
	for _, uri := range redirects {
		if err := ValidateRedirectURI(uri); err != nil {
			return Client{}, documentErrorf("metadata document has an invalid redirect URI")
		}
	}

	if err := validateAuthMethods(raw); err != nil {
		return Client{}, err
	}

	grants, err := optionalStringList(raw, "grant_types", defaultGrantTypes)
	if err != nil {
		return Client{}, err
	}
	responses, err := optionalStringList(raw, "response_types", defaultResponseTypes)
	if err != nil {
		return Client{}, err
	}
	grants = intersect(grants, supportedGrantTypes)
	responses = intersect(responses, supportedResponseTypes)
	if len(grants) == 0 || len(responses) == 0 {
		return Client{}, invalidClientDocument("invalid_client")
	}

	postLogout, err := optionalStringList(raw, "post_logout_redirect_uris", nil)
	if err != nil {
		return Client{}, err
	}
	for _, uri := range postLogout {
		if err := ValidateRedirectURI(uri); err != nil {
			return Client{}, documentErrorf("metadata document has an invalid post-logout redirect URI")
		}
	}

	name, err := optionalString(raw, "client_name")
	if err != nil {
		return Client{}, err
	}
	if _, err := optionalString(raw, "logo_uri"); err != nil {
		return Client{}, err
	}
	if appType, err := optionalString(raw, "application_type"); err != nil {
		return Client{}, err
	} else if appType != "" && appType != "web" && appType != "native" {
		return Client{}, documentErrorf("metadata document has an unknown application_type")
	}

	return Client{
		ID:                     fetchedURL,
		RedirectURIs:           redirects,
		Confidential:           false,
		PreApproved:            false,
		Name:                   name,
		GrantTypes:             grants,
		ResponseTypes:          responses,
		PostLogoutRedirectURIs: postLogout,
		CIMD:                   true,
	}, nil
}

func validateAuthMethods(raw map[string]json.RawMessage) error {
	method, hasMethod, err := optionalStringPresent(raw, "token_endpoint_auth_method")
	if err != nil {
		return err
	}
	methods, hasMethods, err := optionalStringListPresent(raw, "token_endpoint_auth_methods_supported")
	if err != nil {
		return err
	}
	if hasMethod {
		if err := refuseAuthMethod(method); err != nil {
			return err
		}
	}
	if hasMethods {
		if len(methods) == 0 {
			return documentErrorf("metadata document has an empty token_endpoint_auth_methods_supported")
		}
		supportsNone := false
		for _, item := range methods {
			if err := refuseAuthMethod(item); err != nil {
				return err
			}
			if item == "none" {
				supportsNone = true
			}
		}
		if !supportsNone {
			return documentErrorf("metadata document has no supported public client authentication method")
		}
		if hasMethod && !contains(methods, method) {
			return documentErrorf("metadata document authentication methods are inconsistent")
		}
	}
	if hasMethod && method != "none" {
		return documentErrorf("metadata document is not a public client")
	}
	return nil
}

func refuseAuthMethod(method string) error {
	if method == "" {
		return documentErrorf("metadata document has an empty authentication method")
	}
	if _, secret := sharedSecretAuthMethods[method]; secret {
		return documentErrorf("metadata document uses a shared-secret authentication method")
	}
	if method != "none" {
		return documentErrorf("metadata document has an unknown authentication method")
	}
	return nil
}

func refuseForbiddenFields(body []byte) error {
	return refuseForbiddenValue(bytes.TrimSpace(body))
}

func refuseForbiddenValue(raw json.RawMessage) error {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return nil
	}
	switch raw[0] {
	case '{':
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(raw, &obj); err != nil {
			return documentErrorf("metadata document is not a JSON object")
		}
		for key, value := range obj {
			if _, bad := refusedDocumentKeys[strings.ToLower(key)]; bad {
				return documentErrorf("metadata document contains a refused field")
			}
			if err := refuseForbiddenValue(value); err != nil {
				return err
			}
		}
	case '[':
		var items []json.RawMessage
		if err := json.Unmarshal(raw, &items); err != nil {
			return documentErrorf("metadata document field is invalid")
		}
		for _, item := range items {
			if err := refuseForbiddenValue(item); err != nil {
				return err
			}
		}
	}
	return nil
}

func refusePrivateKeyMaterial(raw map[string]json.RawMessage) error {
	encoded, err := json.Marshal(raw)
	if err != nil {
		return documentErrorf("metadata document is not a JSON object")
	}
	lower := strings.ToLower(string(encoded))
	for _, needle := range []string{"-----begin private key", "-----begin rsa private key", "-----begin ec private key", `"d":`, `"private_key"`} {
		if strings.Contains(lower, needle) {
			return documentErrorf("metadata document contains private key material")
		}
	}
	return nil
}

func requiredString(raw map[string]json.RawMessage, key string) (string, error) {
	value, ok := raw[key]
	if !ok {
		return "", documentErrorf("metadata document is missing %s", key)
	}
	return decodeString(key, value)
}

func optionalString(raw map[string]json.RawMessage, key string) (string, error) {
	s, _, err := optionalStringPresent(raw, key)
	return s, err
}

func optionalStringPresent(raw map[string]json.RawMessage, key string) (string, bool, error) {
	value, ok := raw[key]
	if !ok {
		return "", false, nil
	}
	s, err := decodeString(key, value)
	return s, true, err
}

func decodeString(key string, value json.RawMessage) (string, error) {
	if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
		return "", documentErrorf("metadata document field %s is invalid", key)
	}
	var s string
	if err := json.Unmarshal(value, &s); err != nil {
		return "", documentErrorf("metadata document field %s is invalid", key)
	}
	return s, nil
}

func requiredStringList(raw map[string]json.RawMessage, key string) ([]string, error) {
	value, ok := raw[key]
	if !ok {
		return nil, documentErrorf("metadata document is missing %s", key)
	}
	return decodeStringList(key, value)
}

func optionalStringList(raw map[string]json.RawMessage, key string, fallback []string) ([]string, error) {
	list, ok, err := optionalStringListPresent(raw, key)
	if err != nil {
		return nil, err
	}
	if !ok {
		return append([]string(nil), fallback...), nil
	}
	return list, nil
}

func optionalStringListPresent(raw map[string]json.RawMessage, key string) ([]string, bool, error) {
	value, ok := raw[key]
	if !ok {
		return nil, false, nil
	}
	list, err := decodeStringList(key, value)
	return list, true, err
}

func decodeStringList(key string, value json.RawMessage) ([]string, error) {
	if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
		return nil, documentErrorf("metadata document field %s is invalid", key)
	}
	var items []json.RawMessage
	if err := json.Unmarshal(value, &items); err != nil {
		return nil, documentErrorf("metadata document field %s is invalid", key)
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		s, err := decodeString(key, item)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

func intersect(have, supported []string) []string {
	allow := map[string]struct{}{}
	for _, item := range supported {
		allow[item] = struct{}{}
	}
	seen := map[string]struct{}{}
	var out []string
	for _, item := range have {
		if _, ok := allow[item]; !ok {
			continue
		}
		if _, dup := seen[item]; dup {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	return out
}

func contains(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}
