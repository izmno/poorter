# Poorter

Poorter is an open source OAuth 2.1 and OpenID Connect authorization server. It is for people who build MCP servers and small apps.

## Status

The project status is planning. Nothing is released yet.

## Goals

- Provide a standards-based authorization server that MCP clients can sign in to when they are given only a server URL.
- Let applications act as plain OIDC relying parties or OAuth resource servers, with no Poorter-specific client code.
- Offer a pluggable upstream sign-in step. Version 1 ships a generic OIDC connector.
- Stay small enough to review: one binary, one SQL database, one configuration file, and few dependencies.
- Use safe defaults: nothing is open unless the operator opens it.

## v1 non-goals

Version 1 does not include:

- Stored passwords, TOTP, or passkeys
- An admin web UI or user self-service pages
- SAML, LDAP, or SCIM
- Multi-tenancy
- Device flow
- Token exchange

## Planned commands

The `poorter` binary is planned with these commands:

- `serve` runs the authorization server
- `migrate` applies database migrations
- `keys` generates and rotates signing keys
- `check-config` validates configuration
- `user` creates, disables, or invites users for bootstrap and emergencies

The public issuer is configuration, for example `https://auth.example.com`.

## Documentation

- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)
- [Configuration](docs/config.md)
- [MCP client sign-in](docs/mcp-clients.md)
- [Licence](LICENSE)
- [Architecture decision records](docs/adr/README.md)

## Licence

Poorter is released under the [MIT licence](LICENSE).
