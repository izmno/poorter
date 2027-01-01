package oidc

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/izmno/poorter/internal/clients"
)

// Kind names a protocol endpoint that can register with metadata.
type Kind string

const (
	Authorization Kind = "authorization"
	Token         Kind = "token"
	Registration  Kind = "registration"
	Revocation    Kind = "revocation"
	Userinfo      Kind = "userinfo"
	EndSession    Kind = "end_session"
)

// Endpoint is one mounted protocol handler and the capabilities it enforces.
type Endpoint struct {
	Kind          Kind
	Path          string
	Handler       http.Handler
	GrantTypes    []string
	ResponseTypes []string
	AuthMethods   []string
}

var knownKinds = map[Kind]struct{}{
	Authorization: {},
	Token:         {},
	Registration:  {},
	Revocation:    {},
	Userinfo:      {},
	EndSession:    {},
}

var knownGrantTypes = map[string]struct{}{
	"authorization_code": {},
	"refresh_token":      {},
}

var knownResponseTypes = map[string]struct{}{
	"code": {},
}

var knownAuthMethods = map[string]struct{}{
	"none":                {},
	"client_secret_basic": {},
	"client_secret_post":  {},
}

// metadataDocumentBody is the shared JSON document served as OIDC
// discovery and as OAuth authorization server metadata. Endpoint URLs
// and capability lists come only from mounted registrations.
type metadataDocumentBody struct {
	Issuer                                     string   `json:"issuer"`
	JWKSURI                                    string   `json:"jwks_uri"`
	AuthorizationEndpoint                      string   `json:"authorization_endpoint,omitempty"`
	TokenEndpoint                              string   `json:"token_endpoint,omitempty"`
	RegistrationEndpoint                       string   `json:"registration_endpoint,omitempty"`
	RevocationEndpoint                         string   `json:"revocation_endpoint,omitempty"`
	UserinfoEndpoint                           string   `json:"userinfo_endpoint,omitempty"`
	EndSessionEndpoint                         string   `json:"end_session_endpoint,omitempty"`
	ResponseTypesSupported                     []string `json:"response_types_supported,omitempty"`
	SubjectTypesSupported                      []string `json:"subject_types_supported"`
	IDTokenSigningAlgValuesSupported           []string `json:"id_token_signing_alg_values_supported"`
	CodeChallengeMethodsSupported              []string `json:"code_challenge_methods_supported"`
	TokenEndpointAuthMethodsSupported          []string `json:"token_endpoint_auth_methods_supported,omitempty"`
	GrantTypesSupported                        []string `json:"grant_types_supported,omitempty"`
	ScopesSupported                            []string `json:"scopes_supported"`
	ClientIDMetadataDocumentSupported          bool     `json:"client_id_metadata_document_supported"`
	AuthorizationResponseIssParameterSupported bool     `json:"authorization_response_iss_parameter_supported"`
}

func metadataDocument(issuer, jwksURI string, registered []Endpoint) metadataDocumentBody {
	supported, _ := clients.AuthorizationServerMetadata()["client_id_metadata_document_supported"].(bool)
	doc := metadataDocumentBody{
		Issuer:                            issuer,
		JWKSURI:                           jwksURI,
		SubjectTypesSupported:             []string{"public"},
		IDTokenSigningAlgValuesSupported:  []string{"RS256", "ES256", "EdDSA"},
		CodeChallengeMethodsSupported:     []string{"S256"},
		ScopesSupported:                   []string{"openid", "profile", "email", "offline_access"},
		ClientIDMetadataDocumentSupported: supported,
		AuthorizationResponseIssParameterSupported: true,
	}
	for _, ep := range registered {
		url := endpointURL(issuer, ep.Path)
		switch ep.Kind {
		case Authorization:
			doc.AuthorizationEndpoint = url
			doc.ResponseTypesSupported = append([]string(nil), ep.ResponseTypes...)
		case Token:
			doc.TokenEndpoint = url
			doc.GrantTypesSupported = append([]string(nil), ep.GrantTypes...)
			doc.TokenEndpointAuthMethodsSupported = append([]string(nil), ep.AuthMethods...)
		case Registration:
			doc.RegistrationEndpoint = url
		case Revocation:
			doc.RevocationEndpoint = url
		case Userinfo:
			doc.UserinfoEndpoint = url
		case EndSession:
			doc.EndSessionEndpoint = url
		}
	}
	return doc
}

func endpointURL(issuer, path string) string {
	return strings.TrimRight(issuer, "/") + path
}

func validateEndpoint(ep Endpoint) error {
	if _, ok := knownKinds[ep.Kind]; !ok {
		return fmt.Errorf("unknown endpoint kind")
	}
	if ep.Handler == nil {
		return fmt.Errorf("endpoint handler is required")
	}
	if ep.Path == "" || !strings.HasPrefix(ep.Path, "/") || strings.Contains(ep.Path, "?") || strings.Contains(ep.Path, "#") {
		return fmt.Errorf("endpoint path is invalid")
	}
	switch ep.Kind {
	case Authorization:
		if err := requireCapabilities("response type", ep.ResponseTypes, knownResponseTypes); err != nil {
			return err
		}
		if len(ep.GrantTypes) > 0 || len(ep.AuthMethods) > 0 {
			return fmt.Errorf("authorization endpoint declared an unsupported capability")
		}
	case Token:
		if err := requireCapabilities("grant type", ep.GrantTypes, knownGrantTypes); err != nil {
			return err
		}
		if err := requireCapabilities("auth method", ep.AuthMethods, knownAuthMethods); err != nil {
			return err
		}
		if len(ep.ResponseTypes) > 0 {
			return fmt.Errorf("token endpoint declared an unsupported capability")
		}
	default:
		if len(ep.GrantTypes) > 0 || len(ep.ResponseTypes) > 0 || len(ep.AuthMethods) > 0 {
			return fmt.Errorf("endpoint declared an unsupported capability")
		}
	}
	return nil
}

func requireCapabilities(name string, values []string, known map[string]struct{}) error {
	if len(values) == 0 {
		return fmt.Errorf("endpoint declared an empty %s", name)
	}
	seen := map[string]struct{}{}
	for _, value := range values {
		if value == "" {
			return fmt.Errorf("endpoint declared an empty %s", name)
		}
		if _, ok := known[value]; !ok {
			return fmt.Errorf("endpoint declared an unknown %s", name)
		}
		if _, dup := seen[value]; dup {
			return fmt.Errorf("endpoint declared a duplicate %s", name)
		}
		seen[value] = struct{}{}
	}
	return nil
}

func cloneEndpoint(ep Endpoint) Endpoint {
	out := ep
	out.GrantTypes = append([]string(nil), ep.GrantTypes...)
	out.ResponseTypes = append([]string(nil), ep.ResponseTypes...)
	out.AuthMethods = append([]string(nil), ep.AuthMethods...)
	return out
}
