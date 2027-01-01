# Scope, standards and non-goals

## Status

proposed

## Context

MCP clients that know only a server URL need an authorization server with CIMD or DCR. Client ID Metadata Documents (CIMD) and Dynamic Client Registration (DCR) let those clients obtain a client identity without a pre-provisioned registration step.

Applications that use Poorter stay plain OIDC relying parties or resource servers. They need no Poorter-specific client code.

## Decision

Poorter is a standards-based authorization server with a pluggable upstream sign-in step. Version 1 ships a generic OIDC connector.

### Standards

Poorter follows these standards:

- OAuth 2.1
- RFC 6749
- RFC 7636
- RFC 7591
- RFC 8414
- RFC 8707
- RFC 9068
- RFC 9207
- RFC 9700
- RFC 9728
- OIDC Core
- OIDC Discovery
- OIDC RP-Initiated Logout
- the CIMD draft

When a standard and a client disagree, the difference is documented and tested.

### v1 non-goals

Version 1 does not include:

- stored passwords
- TOTP and passkeys
- admin web UI
- self-service pages
- SAML
- LDAP
- SCIM
- multi-tenancy
- device flow
- token exchange

## Consequences

The reviewable surface stays small.

The credential layer comes later behind an interface. Stored passwords, TOTP and passkeys stay out of version 1 so that later work can add them without changing the connector boundary.
