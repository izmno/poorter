package oidc

import "github.com/izmno/poorter/internal/clients"

// metadataDocumentBody is the shared JSON document served as OIDC
// discovery and as OAuth authorization server metadata. Endpoint URLs
// are omitted until those endpoints exist.
type metadataDocumentBody struct {
	Issuer                            string   `json:"issuer"`
	JWKSURI                           string   `json:"jwks_uri"`
	ResponseTypesSupported            []string `json:"response_types_supported"`
	SubjectTypesSupported             []string `json:"subject_types_supported"`
	IDTokenSigningAlgValuesSupported  []string `json:"id_token_signing_alg_values_supported"`
	CodeChallengeMethodsSupported     []string `json:"code_challenge_methods_supported"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`
	GrantTypesSupported               []string `json:"grant_types_supported"`
	ScopesSupported                   []string `json:"scopes_supported"`
	ClientIDMetadataDocumentSupported bool     `json:"client_id_metadata_document_supported"`
}

func metadataDocument(issuer, jwksURI string) metadataDocumentBody {
	supported, _ := clients.AuthorizationServerMetadata()["client_id_metadata_document_supported"].(bool)
	return metadataDocumentBody{
		Issuer:                            issuer,
		JWKSURI:                           jwksURI,
		ResponseTypesSupported:            []string{"code"},
		SubjectTypesSupported:             []string{"public"},
		IDTokenSigningAlgValuesSupported:  []string{"RS256", "ES256", "EdDSA"},
		CodeChallengeMethodsSupported:     []string{"S256"},
		TokenEndpointAuthMethodsSupported: []string{"none", "client_secret_basic", "client_secret_post"},
		GrantTypesSupported:               []string{"authorization_code", "refresh_token"},
		ScopesSupported:                   []string{"openid", "profile", "email", "offline_access"},
		ClientIDMetadataDocumentSupported: supported,
	}
}
