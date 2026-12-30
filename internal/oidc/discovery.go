package oidc

import (
	"strings"

	"github.com/izmno/poorter/internal/clients"
)

// Endpoint names a protocol endpoint that registers itself with metadata
// when it is mounted.
type Endpoint string

const (
	AuthorizationEndpoint Endpoint = "authorization"
	TokenEndpoint         Endpoint = "token"
	RegistrationEndpoint  Endpoint = "registration"
	RevocationEndpoint    Endpoint = "revocation"
	UserinfoEndpoint      Endpoint = "userinfo"
)

var endpointPaths = map[Endpoint]string{
	AuthorizationEndpoint: "/authorize",
	TokenEndpoint:         "/token",
	RegistrationEndpoint:  "/register",
	RevocationEndpoint:    "/revoke",
	UserinfoEndpoint:      "/userinfo",
}

// metadataDocumentBody is the shared JSON document served as OIDC
// discovery and as OAuth authorization server metadata. Endpoint URLs
// and the grant, response and auth-method lists appear only after the
// endpoint that serves them is registered.
type metadataDocumentBody struct {
	Issuer                            string   `json:"issuer"`
	JWKSURI                           string   `json:"jwks_uri"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint,omitempty"`
	TokenEndpoint                     string   `json:"token_endpoint,omitempty"`
	RegistrationEndpoint              string   `json:"registration_endpoint,omitempty"`
	RevocationEndpoint                string   `json:"revocation_endpoint,omitempty"`
	UserinfoEndpoint                  string   `json:"userinfo_endpoint,omitempty"`
	ResponseTypesSupported            []string `json:"response_types_supported,omitempty"`
	SubjectTypesSupported             []string `json:"subject_types_supported"`
	IDTokenSigningAlgValuesSupported  []string `json:"id_token_signing_alg_values_supported"`
	CodeChallengeMethodsSupported     []string `json:"code_challenge_methods_supported"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported,omitempty"`
	GrantTypesSupported               []string `json:"grant_types_supported,omitempty"`
	ScopesSupported                   []string `json:"scopes_supported"`
	ClientIDMetadataDocumentSupported bool     `json:"client_id_metadata_document_supported"`
}

func metadataDocument(issuer, jwksURI string, registered map[Endpoint]bool) metadataDocumentBody {
	supported, _ := clients.AuthorizationServerMetadata()["client_id_metadata_document_supported"].(bool)
	doc := metadataDocumentBody{
		Issuer:                            issuer,
		JWKSURI:                           jwksURI,
		SubjectTypesSupported:             []string{"public"},
		IDTokenSigningAlgValuesSupported:  []string{"RS256", "ES256", "EdDSA"},
		CodeChallengeMethodsSupported:     []string{"S256"},
		ScopesSupported:                   []string{"openid", "profile", "email", "offline_access"},
		ClientIDMetadataDocumentSupported: supported,
	}
	if registered[AuthorizationEndpoint] {
		doc.AuthorizationEndpoint = endpointURL(issuer, AuthorizationEndpoint)
		doc.ResponseTypesSupported = []string{"code"}
	}
	if registered[TokenEndpoint] {
		doc.TokenEndpoint = endpointURL(issuer, TokenEndpoint)
		doc.GrantTypesSupported = []string{"authorization_code", "refresh_token"}
		doc.TokenEndpointAuthMethodsSupported = []string{"none", "client_secret_basic", "client_secret_post"}
	}
	if registered[RegistrationEndpoint] {
		doc.RegistrationEndpoint = endpointURL(issuer, RegistrationEndpoint)
	}
	if registered[RevocationEndpoint] {
		doc.RevocationEndpoint = endpointURL(issuer, RevocationEndpoint)
	}
	if registered[UserinfoEndpoint] {
		doc.UserinfoEndpoint = endpointURL(issuer, UserinfoEndpoint)
	}
	return doc
}

func endpointURL(issuer string, ep Endpoint) string {
	path, ok := endpointPaths[ep]
	if !ok {
		return ""
	}
	return strings.TrimRight(issuer, "/") + path
}

func knownEndpoint(ep Endpoint) bool {
	_, ok := endpointPaths[ep]
	return ok
}
