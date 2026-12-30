# Build-or-adopt spike

This record answers the Phase 0 build-or-adopt questions for the OAuth 2.1 and OpenID Connect core.

The candidates are:

- zitadel/oidc
- luikyv/go-oidc
- fully own code

giantswarm/mcp-oauth is a reference for SSRF and consent. It is not a candidate.

## Method

Each candidate library was tried with a throwaway server. Each of those servers used static clients and a fake upstream.

The throwaway servers ran on 30 December 2026 with these sources:

- zitadel/oidc v3.57.1, commit `1af5ae8`, licence Apache-2.0
- luikyv/go-oidc v0.29.0, commit `0fd3299`, licence MIT
- giantswarm/mcp-oauth commit `b288fa0`, licence Apache-2.0, read for SSRF and consent

The fake upstream issued a fixed subject after a redirect. Each throwaway server registered one static public client, sent the browser through the fake upstream, showed a consent step, and completed the authorization code flow with PKCE S256.

The spike code stayed outside this repository.

Fully own code was tried the same way: a throwaway server with static clients and a fake upstream.

## Answers

| Question | zitadel/oidc | luikyv/go-oidc | fully own code |
| --- | --- | --- | --- |
| Discovery | Yes. The throwaway server served `/.well-known/openid-configuration` with the configured issuer, authorization endpoint, and token endpoint. | Yes. The throwaway server served `/.well-known/openid-configuration` with the configured issuer, authorization endpoint, and token endpoint. | Yes. The throwaway server served discovery from the configured issuer. |
| PKCE | Partial. S256 worked. Authorize without PKCE still issued a code, and `plain` was accepted. The library requires PKCE at the token endpoint only for public clients. | Yes. S256 worked. Authorize without PKCE was refused, and `plain` was refused when only S256 was enabled and PKCE was required. | Yes. The throwaway server required S256 and refused a missing challenge and `plain`. |
| Refresh rotation with reuse detection | Partial. Rotation and reuse detection live in storage. The spike store rotated the refresh token and rejected the previous token. The library does not revoke the grant on reuse. | Partial. `RefreshTokenRotation` issued a new refresh token and the previous token failed. The grant stores the current refresh token in plaintext. Grant revocation on reuse is left to the store. | Yes. The throwaway server rotated the refresh token, rejected reuse, and revoked the grant. |
| RFC 8707 audience | Partial. Discovery advertised resource indicators. The access token audience became the resource only after storage implemented the access-token audience hook. | Yes. With resource indicators enabled, the access token audience matched `https://mcp.example.com/mcp`. Discovery did not advertise `resource_indicators_supported` in this run. | Yes. The `resource` value became the access token audience. |
| RFC 9207 `iss` | Yes. With issuer identification enabled, the authorization redirect included `iss` and discovery advertised the parameter. | Yes. With the issuer response parameter enabled, the authorization redirect included `iss` and discovery advertised the parameter. | Yes. Every authorization redirect included `iss`. |
| Custom client store | Yes. Clients are loaded through `GetClientByClientID` on the storage interface, so a custom store can resolve static clients, CIMD, and DCR. | Yes. Static clients, `ClientFunc`, DCR, and CIMD managers can resolve clients from a custom store. | Yes. The throwaway server resolved the static client from its own store. |
| Consent hook | Yes. The library redirects to `Client.LoginURL`. The application owns login and consent, then marks the request done. | Yes. An authentication policy callback can show consent and finish the authorization session. | Yes. The throwaway server showed a consent step before issuing a code. |
| Own storage | Yes. The provider requires an `op.Storage` implementation for requests, codes, tokens, clients, and keys. | Yes. Grant, session, refresh, and client managers can be implemented by the application. The default manager is in-memory. | Yes. The throwaway server kept requests, codes, and refresh tokens in its own store. |

## Notes on zitadel/oidc

The library is an OpenID Provider framework. The spike storage implemented the required storage and client interfaces and kept the data in memory.

PKCE S256 is advertised when enabled. The spike authorize request without a challenge still produced a code. A `plain` challenge was also accepted. Token exchange for a public client requires PKCE. A confidential client can finish the code flow without PKCE.

Refresh token rotation is a storage duty. The library asks storage to create a new refresh token and to look up a presented refresh token. Reuse detection and grant revocation are storage duties as well.

RFC 8707 support validates resource syntax and then asks storage to bind the audience. The first spike token kept the client id as `aud` until storage returned the granted resource as the access token audience.

The issuer is a function of configuration when the provider is created with a static issuer. The library also offers helpers that take the issuer from the request host or forwarded headers.

The published feature list includes implicit flow, token exchange, device authorization, and JWT profile grants. Those grants are outside the version 1 scope of this project.

## Notes on luikyv/go-oidc

The library is a configurable OpenID Provider. The spike used a static client, an application storage manager, required PKCE S256, refresh token rotation, resource indicators, and the issuer response parameter.

The authentication policy callback handled the fake upstream login and the consent step.

Refresh rotation replaced the refresh token on the grant. A reused previous token failed lookup. The grant record keeps the refresh token in plaintext and recommends encryption at rest. Reuse does not by itself revoke the grant unless the store does that.

CIMD fetching is available. The default metadata HTTP client refuses non-public addresses at dial time. CIMD policy, allowlists, and cache rules still belong to the application.

The library also implements dynamic client registration, pushed authorization, JAR, JARM, device flow, CIBA, federation, and credential issuance. Those features are outside the version 1 scope of this project.

## Notes on fully own code

The throwaway server implemented discovery, required PKCE S256, refresh rotation with reuse detection and grant revocation, RFC 8707 audience, RFC 9207 `iss`, a static client store, a consent step, and its own storage.

That path keeps the protocol surface to the endpoints this project plans to ship, and it keeps storage on the planned SQL interface.

## Notes on giantswarm/mcp-oauth

### SSRF

giantswarm/mcp-oauth fetches Client ID Metadata Documents over HTTPS. Before the fetch it checks that the client id is an HTTPS URL with a path, no userinfo, no query, and no fragment.

It resolves the host and refuses addresses that are not globally reachable, including private and loopback ranges, unless a deprecated private-address allowance is set. The HTTP transport dials only addresses it has already checked, so a DNS answer that changes between lookup and connect cannot reach a private address.

The fetch sends `Accept: application/json`, requires HTTP 200, limits the body, and rejects a document that contains a client secret.

### Consent

giantswarm/mcp-oauth shows a consent page when the client is not trusted for the requested redirect URI. A trusted client skips that page only for redirect URIs the operator listed, so a later metadata change cannot widen the trust.

The pending consent is stored per browser, bound with a cookie, and consumed once. The consent POST checks origin, and the page is served with a content security policy that forbids framing.

The page treats the client name as a self-asserted claim. Loopback-only clients are marked as such.

## Outcome

The spike supports ADR 0002.
