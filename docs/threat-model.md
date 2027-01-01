# Threat model

Status: draft

This draft is the first written threat model for Poorter. It names the assets, actors, and trust boundaries, and it lists the threats that later work must counter. Countermeasures and tests below are planned. They are not implemented in this draft.

The public issuer is configuration, for example `https://auth.example.com`.

## Assets

Poorter protects these assets:

- signing keys
- authorization codes
- tokens
- sessions
- upstream secrets

Signing keys mint ID tokens and access tokens. Authorization codes, tokens, and sessions let a client or a browser act as a user. Upstream secrets let Poorter complete the upstream sign-in step.

## Actors

- **Browser user.** A person who opens a client, follows redirects, and approves or denies consent in the browser.
- **Client.** An OAuth or OpenID Connect client, including an MCP client that knows only a server URL. A client may be static, registered through DCR, or identified by a CIMD URL.
- **Upstream provider.** The identity provider that authenticates the browser user during the upstream sign-in step. Version 1 ships a generic OIDC connector.
- **Resource server.** An API that accepts a Poorter access token, for example `https://mcp.example.com/mcp`.
- **Operator.** The person who configures the issuer, clients, policies, and secrets.
- **Attacker.** Anyone who can send requests, host a lookalike client, intercept a redirect, or supply a malicious metadata document or upstream claim.

## Trust boundaries

- The browser and Poorter. Consent pages, session cookies, and authorization redirects cross this boundary.
- The client and Poorter. Authorization requests, token requests, DCR, and CIMD client identifiers cross this boundary.
- Poorter and the upstream provider. The upstream redirect, callback, token exchange, and ID token cross this boundary.
- Poorter and a CIMD host. The metadata fetch leaves Poorter and reaches a URL supplied as a client identifier.
- Poorter and the resource server. Access tokens cross this boundary. The resource server trusts the issuer and the audience.
- The operator configuration and the running process. Secrets come from the environment. Structure comes from the configuration file. Published URLs come from the configured issuer, never from request host headers.
- The process and the database. Signing keys, hashed codes, hashed refresh tokens, hashed session identifiers, and client records cross this boundary. Session identifiers are stored hashed.

## Threats

Each row names one listed threat, the planned countermeasure, and the planned test that will prove that countermeasure.

| Threat | Countermeasure | Test |
| --- | --- | --- |
| phishing through lookalike clients | Show consent for every client the operator did not pre-approve. Display the client name and the host of the client identifier, the host of the redirect URI, the resource, and the scopes, and state that the name is self-asserted. Match redirect URIs exactly, except the loopback port. CIMD supports only `allowlist` and `pattern` policies, with no open mode. Default CIMD policy is `allowlist`. An invalid client identifier or redirect URI shows an error page and never redirects. A post-logout redirect URI is used only when it exactly matches one registered for the client named by a valid ID token hint or `client_id`. | An authorization request from a lookalike client shows the lookalike host on the consent page. An unknown CIMD URL or a mismatched redirect URI returns an error page and does not redirect to the client. An unregistered `post_logout_redirect_uri` shows the signed-out page and does not redirect. |
| confused deputy at the upstream | Register Poorter as its own client at the upstream provider. Bind upstream state to the browser with a `__Host-` cookie nonce. Use PKCE, `nonce`, and ID token validation on the upstream round trip. Refuse expired or mismatched state. | A callback with missing, expired, or mismatched upstream state is refused. A callback whose cookie nonce does not match the stored state is refused. |
| code interception | Require PKCE S256 for every client and reject `plain`. Bind each authorization code to the client, the redirect URI, and the PKCE challenge. Keep codes single use and short lived. A second use revokes the tokens issued from the first use. | An authorize request without PKCE, or with `plain`, is refused. A token request with a stolen code and the wrong verifier fails. Reuse of a code revokes the tokens derived from it. |
| token theft | Issue short-lived access tokens. Rotate refresh tokens on every use and revoke the grant when an old refresh token is replayed. Refresh tokens are bound to the client they were issued to. Refresh tokens expire after 14 days idle or 90 days absolute. Store refresh tokens and authorization codes as hashes. Authorization codes are never logged or placed anywhere except the single redirect to the registered redirect URI. Keep tokens, refresh tokens, secrets, cookies, and `Authorization` headers out of logs, URLs, and error messages. Send `Cache-Control: no-store` on authorize, token, register, consent, and userinfo. | Replay of a previous refresh token revokes the grant. A refresh token presented by a different client is refused. A refresh token past the idle or absolute lifetime is refused. Logs and error pages from a completed flow contain no code, token, refresh token, secret, cookie, or `Authorization` header. The authorization code appears only on the single redirect to the registered redirect URI. |
| SSRF | Fetch CIMD documents only through the SSRF-safe fetcher. Require HTTPS. Refuse special-use addresses at dial time, after DNS. Never follow redirects. Read a bounded body with a short timeout. Fetch only the metadata document, never URLs found inside it. | CIMD fetches to loopback, link-local, private ranges, IPv4-mapped IPv6, a name that resolves to a private address, and a name whose answer changes between lookup and dial are refused. Redirects, oversized bodies, and slow bodies are refused. |
| enumeration | Default sign-up policy is deny. A person who is not allowed gets no account and no tokens. Unknown or invalid clients and redirect URIs receive the same class of error page. Disabled users cannot obtain new tokens. Responses do not reveal whether a user record exists. | A sign-in that policy does not allow creates no account and issues no tokens. Unknown client identifiers and unknown users produce error responses that do not disclose extra account state. |
| denial of service through DCR and CIMD fetches | Apply rate limits and body size limits on `/register`, `/authorize`, `/token`, the consent POST, and the callback. Bound CIMD response size and fetch time. Expire unused DCR registrations. Keep DCR behind a policy switch. | Requests over the rate or body limit are refused. A CIMD fetch that exceeds the size or time bound is refused. Unused DCR registrations expire. |
| malicious upstream claims | Accept an upstream identity only after ID token validation for the configured issuer. Copy email only from validated claims. Never link two identities by email alone unless the upstream marks the email verified and the connector is configured to trust email. `sub` in Poorter tokens is the Poorter user id. | An upstream ID token with the wrong issuer, audience, nonce, or signature is refused. An unverified email does not link identities. A user blocked by sign-up policy receives no account. |
| CSRF on the consent approval | Apply a per-session anti-CSRF check on the consent POST: an Origin check plus a synchronizer token, with a `SameSite=Lax` `__Host-` session cookie. | A cross-site consent approval is rejected. |
| CSRF on logout | A `GET /logout` ends a live session only when `id_token_hint` is a valid ID token for that session user. Any other live-session logout requires a same-origin confirmation `POST` with a synchronizer token. | A cross-site `GET /logout` with another user's ID token leaves the session intact. |
| clickjacking on consent | Serve consent, login, and error pages with `Content-Security-Policy: frame-ancestors 'none'` and `X-Frame-Options: DENY`. | Consent, login, and error pages cannot be framed. |
| mix-up attacks | Poorter emits the RFC 9207 `iss` parameter on authorization responses so clients can check it. On Poorter's upstream callback, the issuer check applies: bind the upstream round trip to the configured upstream issuer. | A response with a mismatched issuer is rejected. An upstream callback whose issuer does not match the configured upstream issuer is rejected. |
| signing key compromise | Encrypt signing keys at rest with a master key from the environment. Rotate signing keys. `/jwks` publishes only public keys. A rotated-out public key stays published until tokens signed with it expire. | Signing keys are never stored or logged in plaintext. `/jwks` returns only public keys. After rotation, the previous public key remains on `/jwks` until tokens signed with it expire. |
| session theft | Set session cookies with `Secure`, `HttpOnly`, `SameSite=Lax`, and the `__Host-` prefix. Generate session identifiers at random, store them hashed, and rotate them at login. Enforce idle and absolute session timeouts. | Session cookies carry `Secure`, `HttpOnly`, `SameSite=Lax`, and the `__Host-` prefix. Session identifiers are unguessable, stored hashed, and change at login. A session past the idle or absolute timeout is refused. |
| access token audience confusion | Bind the grant to the RFC 8707 `resource` from the authorization request and show that resource on consent. Bind the access token `aud` to that resource. The configured default audience applies only when the authorization request omitted `resource`. Once a grant is bound to a resource, a token or refresh request that omits `resource` keeps the grant's resource; a present `resource` must match it. Reject a disallowed resource. | Authorize and consent for resource A, exchange the code with `resource` omitted, and the token audience stays A. A token request for a different resource than the authorized one is refused. A disallowed resource is rejected. A token issued for one resource is refused by another resource. |
| XSS on consent, login and error pages | Escape all client-controlled text, including `client_name` from CIMD or DCR. Serve those pages with a strict Content-Security-Policy that includes `script-src`. Load no remote images. | A client name that contains markup renders as text on consent, login, and error pages. |
| CIMD client_id binding | The document `client_id` must exactly equal the requested client identifier URL and the URL fetched. Reject a document that contains a secret, a shared-secret auth method, or a private key. | A mismatched CIMD document is refused and never redirected. A document with a secret, a shared-secret auth method, or a private key is refused. |
| redirect URI scheme | Accept a redirect URI only when it is `https`, or `http` on loopback (`localhost`, `127.0.0.1`, `[::1]`). | A non-loopback `http` redirect URI is refused. `javascript:` and custom-scheme redirect URIs are refused. |
| scope escalation | Issue only consented scopes. Refuse a token or refresh request that asks for more. A refresh can keep or reduce scope. | A token or refresh request that asks for a scope beyond the consented set is refused. A refresh that keeps or reduces scope succeeds. |
| issuer from configuration | Take the issuer and every published URL from configuration. Ignore `Host` and forwarded headers when building those URLs. | A request with a forged `Host` or forwarded header does not change the issuer or any published URL. |
| CORS with credentials | Token and userinfo endpoints send no permissive CORS response that allows credentials. | A credentialed cross-origin request to the token or userinfo endpoint does not receive a permissive CORS response. |
| disabled user | Disabling a user revokes that user's refresh tokens and grants. New tokens are refused. | After a user is disabled, existing refresh tokens and grants are revoked and a new token request is refused. |
| unsupported grants | Support only the authorization code and refresh token grants. Refuse implicit and password grants. | An implicit grant request is refused. A password grant request is refused. |

## Open decisions for review

These defaults come from the current plan and stay open for review:

- Consent is not remembered in version 1.
- Access token lifetime is about 10 minutes.

Settled decisions:

- Refresh token lifetimes are 14 days idle and 90 days absolute.
- CIMD supports only `allowlist` and `pattern` policies, with no open mode. The default is `allowlist`.

## Out of scope for this draft

This draft does not implement the countermeasures. Independent review of the authorize and token paths comes later.
