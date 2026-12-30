# Build or adopt

## Status

proposed

## Context

Poorter needs an OAuth 2.1 and OpenID Connect authorization server with discovery, PKCE, refresh rotation with reuse detection, RFC 8707 audience, RFC 9207 `iss`, a custom client store, a consent hook, and its own storage.

The candidates were zitadel/oidc, luikyv/go-oidc, and fully own code. Each library was tried with a throwaway server that used static clients and a fake upstream. The answers are in [the spike record](../spike-build-or-adopt.md).

zitadel/oidc is Apache-2.0. luikyv/go-oidc is MIT. Both licences are compatible with this project's MIT licence.

## Decision

Poorter implements the authorization server as fully own code.

Own code keeps the protocol limited to the planned endpoints and keeps storage on the planned SQL interface. It lets Poorter enforce PKCE S256 for every client and revoke the grant when a refresh token is reused.

## Consequences

The repository takes no dependency on zitadel/oidc or luikyv/go-oidc.

The package layout stays:

- `cmd/poorter` for the binary and its commands
- `internal/oauth` for authorize, token, revoke, PKCE, refresh rotation, reuse detection, RFC 8707, and RFC 9207
- `internal/oidc` for discovery, ID tokens, and userinfo
- `internal/clients` for static clients, CIMD, and DCR
- `internal/fetch` for the SSRF-safe metadata fetcher used by CIMD
- `internal/connectors` for the upstream sign-in step
- `internal/consent` for the consent decision
- `internal/keys` for signing keys
- `internal/store` for the SQL interface and the MySQL and SQLite implementations
- `internal/policy` for operator policies
- `internal/web` for consent and error pages

Protocol behaviour, storage hashing, and consent pages are written in these packages and covered by this project's tests.

giantswarm/mcp-oauth remains a reference for SSRF-safe metadata fetches and consent pages. It is not a dependency.
