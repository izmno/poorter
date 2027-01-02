# MCP client sign-in

This guide describes how an MCP client signs in to Poorter. Examples use placeholder hosts such as `https://mcp.example.com`. Validate every config example with `poorter check-config`.

An MCP client uses the authorization code grant with PKCE `S256`. Discovery is published at `/.well-known/oauth-authorization-server` and `/.well-known/openid-configuration`. Metadata lists `client_id_metadata_document_supported` as true. Authorization responses include the `iss` parameter.

Public authorization, token, revocation, callback, and consent requests are subject to rate and body limits. See the [request limits](config.md#request-limits) section of `docs/config.md`. `X-Forwarded-For` is trusted only when the direct connection is a configured trusted proxy.

## Defaults

| Setting | Default |
| --- | --- |
| `dcr.enabled` | `false` |
| `access_token_lifetime` | `10m` |
| `refresh_token_idle_lifetime` | `336h` |
| `refresh_token_absolute_lifetime` | `2160h` |
| consent remembered | `false` |

## Security statements

| Statement |
| --- |
| An empty DCR allowlist allows loopback redirect URIs only. |
| Consent is not remembered. |
| DCR is off by default. |
| X-Forwarded-For is trusted only from configured proxies. |

## Client resolution order

Poorter resolves a client in this order: static, then CIMD, then DCR.

A `client_id` that is not an HTTPS URL is looked up as a static client first. If no static client matches, Poorter looks up a dynamically registered client.

A `client_id` that is an HTTPS URL is a CIMD client identifier. Static client identifiers cannot be HTTPS URLs. CIMD resolution does not fall through to DCR.

Static clients are listed by the operator and are pre-approved. CIMD clients and registered clients are never pre-approved.

## Static clients

```yaml
issuer: https://auth.example.com
clients:
  - client_id: mcp-inspector
    redirect_uris:
      - https://client.example.com/callback
keys:
  master_key_env: POORTER_MASTER_KEY
```

A static client receives an authorization code without a consent page after sign-in. Redirect URI matching is exact, except that the port of a loopback `http` URI is ignored.

## CIMD client identifiers

A CIMD `client_id` is an HTTPS URL with a path. The URL must not contain userinfo or a fragment. Poorter fetches the document and requires the document `client_id` to equal the fetched URL. The document must list at least one redirect URI.

When `cimd.mode` is omitted, the mode is `allowlist`. In `allowlist` mode a CIMD URL is accepted only when it exactly equals an allowlist `url`. A redirect URI is accepted only when it is listed for that entry and listed in the fetched document. For a loopback `http` redirect URI, that allowlist match ignores the port.

To allowlist a CIMD URL with its redirect URIs:

```yaml
issuer: https://auth.example.com
cimd:
  mode: allowlist
  allowlist:
    - url: https://client.example.com/oauth.json
      redirect_uris:
        - https://client.example.com/callback
keys:
  master_key_env: POORTER_MASTER_KEY
```

In `pattern` mode the host of the CIMD URL must match one `cimd.patterns` entry. `*.example.com` matches `client.example.com`. A bare `*` pattern is refused. `cimd.mode: open` is refused.

## Dynamic client registration

Dynamic client registration is a legacy registration method. The default for `dcr.enabled` is listed in Defaults. An operator enables dynamic client registration in configuration. When registration is omitted or left disabled, `POST /register` answers 404, no registration is stored, and metadata does not list `registration_endpoint`.

When registration is enabled, `POST /register` accepts a JSON body for a public client. The response contains a new `client_id` and never includes a `client_secret`. Redirect URIs must be exact entries of `dcr.redirect_uri_allowlist`, or loopback `http` URIs. Each URI must use `https` or loopback `http`, and must not contain a fragment or a wildcard. When `dcr.redirect_uri_allowlist` is empty, registration accepts loopback redirect URIs only. Keep a non-empty allowlist and leave `dcr.rate_limit` at its default or another explicit positive limit.

To configure the DCR redirect allowlist:

```yaml
issuer: https://auth.example.com
dcr:
  enabled: true
  redirect_uri_allowlist:
    - https://client.example.com/callback
  rate_limit: 10
keys:
  master_key_env: POORTER_MASTER_KEY
```

Registered clients are never pre-approved, so every sign-in shows the consent page. Unused registrations expire after `dcr.unused_expiry`, which defaults to 30 days.

## Consent page

After sign-in, an operator-listed static client skips the consent page. Any other client, including a CIMD client or a registered client, sees a consent page.

The consent page shows:

- the client name
- the requested scopes
- a Resource line, even when the request named no resource
- the host of the redirect URI
- for a CIMD client, the host of the `client_id`
- a note that the client name is self-asserted

For a registered client whose `client_id` is not a URL, the page shows the host of the redirect URI and does not present the `client_id` as a host.

The page is submitted with `POST /consent`. Approving redirects to the client with a code. Denying redirects with `error=access_denied`.

Consent is not remembered: the same user sees the page again on the next authorization. When a user approves a CIMD client, Poorter stores a fingerprint of that client's `redirect_uris` and key material. If that fingerprint later differs from the current document, consent is shown again.

## Tokens, resource indicators, and revocation

The default for `access_token_lifetime` is listed in Defaults. Values shorter than one minute or longer than ten minutes are refused.

The defaults for `refresh_token_idle_lifetime` and `refresh_token_absolute_lifetime` are listed in Defaults. A refresh token is issued when the granted scope includes `offline_access` and the client allows the `refresh_token` grant. Refresh tokens rotate on use.

```yaml
issuer: https://auth.example.com
allowed_resources:
  - https://mcp.example.com/mcp
keys:
  master_key_env: POORTER_MASTER_KEY
```

`allowed_resources` lists resource indicators that `/authorize` and `/token` may accept. A request `resource` must match a listed value exactly. An unlisted or mismatched `resource` is refused with `invalid_target`. When the list is omitted or empty, every `resource` is refused. A listed `resource` becomes the access-token audience. A request without `resource` keeps the default audience.

`POST /revoke` revokes a refresh token or an access token that belongs to the authenticated client. Revoking either token revokes the grant, including the related access tokens and refresh tokens. An unknown token, or a token that belongs to another client, still answers 200 and does not revoke that other grant. A missing `token` parameter is refused with `invalid_request`.

## Recorded client behaviour

No manual MCP client test has been recorded. The table below is unverified. Every result cell is marked not yet observed. Do not treat these cells as measured `client_id` values, redirect URIs, or DCR bodies.

| Client name | Version | Date | `client_id` used | Redirect URIs | DCR body | Result |
| --- | --- | --- | --- | --- | --- | --- |
| Manual MCP client test | not yet observed | not yet observed | not yet observed | not yet observed | not yet observed | not yet observed |
