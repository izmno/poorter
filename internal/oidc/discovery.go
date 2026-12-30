package oidc

import "github.com/izmno/poorter/internal/clients"

type discoveryDocumentBody struct {
	Issuer                            string   `json:"issuer"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint"`
	JWKSURI                           string   `json:"jwks_uri"`
	ResponseTypesSupported            []string `json:"response_types_supported"`
	SubjectTypesSupported             []string `json:"subject_types_supported"`
	IDTokenSigningAlgValuesSupported  []string `json:"id_token_signing_alg_values_supported"`
	CodeChallengeMethodsSupported     []string `json:"code_challenge_methods_supported"`
	GrantTypesSupported               []string `json:"grant_types_supported"`
	ScopesSupported                   []string `json:"scopes_supported"`
	ClientIDMetadataDocumentSupported bool     `json:"client_id_metadata_document_supported"`
}

func discoveryDocument(issuer, jwksURI string) discoveryDocumentBody {
	supported, _ := clients.AuthorizationServerMetadata()["client_id_metadata_document_supported"].(bool)
	return discoveryDocumentBody{
		Issuer:                            issuer,
		AuthorizationEndpoint:             issuer + "/authorize",
		JWKSURI:                           jwksURI,
		ResponseTypesSupported:            []string{"code"},
		SubjectTypesSupported:             []string{"public"},
		IDTokenSigningAlgValuesSupported:  []string{"RS256", "ES256", "EdDSA"},
		CodeChallengeMethodsSupported:     []string{"S256"},
		GrantTypesSupported:               []string{"authorization_code", "refresh_token"},
		ScopesSupported:                   []string{"openid", "profile", "email", "offline_access"},
		ClientIDMetadataDocumentSupported: supported,
	}
}
