# Configuration

Poorter reads one YAML config file. Secrets are never written in that file. Each secret is the name of an environment variable.

## Connectors

```yaml
connectors:
  - name: corp
    type: oidc
    issuer: https://idp.example.com
    client_id: poorter
    client_secret_env: POORTER_CONNECTOR_CORP_SECRET
    scopes:
      - openid
      - profile
      - email
```

Each connector needs `name`, `type`, `issuer`, `client_id`, `client_secret_env`, and `scopes`. The only supported type is `oidc`. Optional claim names are `subject_claim`, `email_claim`, and `name_claim`; they default to `sub`, `email`, and `name`. `sub` is the recommended subject claim. When `subject_claim` is `email`, the upstream ID token must contain `email_verified=true`. Optional `trust_email` defaults to false. When it is true and the upstream asserts a verified email, an unknown identity may be linked to the single active user with that email only if that stored email was set by the operator or previously recorded from a `trust_email` connector. An email stored from an untrusted connector is not used for linking. The client secret is read from the named environment variable and is never written in the config file.

## Sign-up

```yaml
signup:
  policy: invite
```

`signup.policy` is `invite`, `allowed_emails`, `allowed_domains`, or `open`. When it is omitted, the policy is `invite`. An unknown identity is admitted only when the policy allows it. `invite` requires a verified email and either an unused invite or an operator-created user with that email. `allowed_emails` and `allowed_domains` require a verified email on the configured list. Domain matching compares only the part after the last `@`, case-insensitively, and requires equality with the listed domain. `open` admits an unknown identity. A refused sign-up redirects to the client's validated redirect URI with `error=access_denied` and stores no authorization code.

`poorter user create --email`, `poorter user invite --email`, and `poorter user disable --id` or `--email` create a user, create an invite, and disable a user. Inviting the same email twice keeps one invite.

After sign-in, an operator-listed static client receives an authorization code without a consent page. Any other client, including a CIMD client, sees a consent page that names the client, the requested scopes, and the resource. For a CIMD client the page also shows the host of the `client_id` and the host of the redirect URI, and states that the client name is self-asserted. For a registered client whose `client_id` is not a URL, the page shows the host of the redirect URI and does not present the `client_id` as a host. The page is submitted with `POST /consent` and a CSRF token bound to the browser session and the pending request. Approving redirects to the client with a code. Denying redirects with `error=access_denied`. When a user approves a CIMD client, Poorter stores a fingerprint of that client's `redirect_uris` and key material with the user's last consent for that client. If that fingerprint later differs from the current document, consent is shown again. Consent is not remembered: the same user sees the page again on the next authorization.

## Tokens

```yaml
issuer: https://auth.example.com
audience: https://api.example.com
access_token_lifetime: 10m
refresh_token_idle_lifetime: 336h
refresh_token_absolute_lifetime: 2160h
limits:
  rate:
    authorize: 60
    token: 30
    revoke: 30
    callback: 60
    consent: 30
  body:
    authorize: 16384
    token: 16384
    revoke: 16384
    callback: 16384
    consent: 16384
trusted_proxies: []
```

`audience` is the default access-token audience until resource indicators set `aud`. When it is omitted, the audience is the issuer.

```yaml
allowed_resources:
  - https://mcp.example.com/mcp
```

`allowed_resources` lists resource indicators that `/authorize` and `/token` may accept. Each value is an absolute URI without a fragment. A request `resource` must match a listed value exactly. An unlisted or mismatched `resource` is refused with `invalid_target`. When the list is omitted or empty, every `resource` is refused. A request without `resource` keeps the default audience.

`access_token_lifetime` is a Go duration in whole seconds. The default is `10m`. Values shorter than `1m` or longer than `10m` are refused, matching the retired-key JWKS overlap so tokens never outlive their published key.

`refresh_token_idle_lifetime` is a Go duration in whole seconds. The default is `336h` (14 days). A refresh token that is unused for longer than this lifetime is refused.

`refresh_token_absolute_lifetime` is a Go duration in whole seconds. The default is `2160h` (90 days). A refresh token cannot be used after this lifetime from grant creation, even if it was refreshed recently. The idle lifetime must not exceed the absolute lifetime.

## Sessions

```yaml
session_idle_lifetime: 12h
session_absolute_lifetime: 168h
```

`session_idle_lifetime` is a Go duration in whole seconds. The default is `12h`. A browser session that is unused for longer than this lifetime is ended.

`session_absolute_lifetime` is a Go duration in whole seconds. The default is `168h` (7 days). A session cannot be used after this lifetime from creation, even if it was used recently. The idle lifetime must not exceed the absolute lifetime.

After a successful upstream sign-in, Poorter sets a `__Host-poorter_session` cookie. The cookie is `Secure`, `HttpOnly`, `SameSite=Lax`, `Path=/`, and host-only. The session id is stored only as a hash. A later `/authorize` from the same browser with a valid session continues as that user without another upstream sign-in. Disabling a user ends that user's sessions.

## Logout

`GET` or `POST /logout` ends the browser SSO session and clears the session cookie. Optional parameters are `id_token_hint`, `client_id`, `post_logout_redirect_uri`, and `state`.

`id_token_hint` is accepted when it is an ID token issued by Poorter. Signature, issuer, and audience are checked against the published keys. Expiry is ignored. A valid hint identifies the client. When the hint is absent, `client_id` may identify the client.

`post_logout_redirect_uri` is used only when it exactly matches a URI registered for that client. Otherwise Poorter shows a signed-out page and does not redirect. When `state` was sent and the redirect is used, `state` is added to the redirect.

A `GET /logout` does not end a live session unless `id_token_hint` is a valid ID token whose subject is the session user. Otherwise Poorter shows a confirmation page, and the session ends only after a `POST` with the confirmation token. The confirmation page uses `Referrer-Policy: same-origin`. When the request already names a validated `post_logout_redirect_uri`, the confirmation page CSP `form-action` allows that URI's origin. A confirmed `POST` that uses a registered `post_logout_redirect_uri` answers with `303` and `Location`.

Refresh tokens stay valid after browser logout unless they are revoked separately.

```yaml
clients:
  - client_id: web-app
    redirect_uris:
      - https://app.example.com/callback
    post_logout_redirect_uris:
      - https://app.example.com/signed-out
```

`post_logout_redirect_uris` lists the exact URIs that `/logout` may redirect to after sign-out. Each value follows the same URI rules as `redirect_uris`.

## Request limits

`limits.rate.authorize`, `limits.rate.token`, `limits.rate.revoke`, `limits.rate.callback`, and `limits.rate.consent` are the maximum requests allowed from one client address in one minute. The defaults are `60` for `/authorize` and `/callback/{connector}`, and `30` for `/token`, `/revoke`, and the consent POST. Each rate must be an integer from `1` to `10000`. `limits.body` sets the request body limit in bytes for the same endpoints. The default body limit is `16384`. A request over the body limit receives 413. A request over the rate limit receives 429 and `Retry-After`. Limit responses contain no request data. Each body limit must be a positive integer. `0`, a negative value, or a non-number is refused.

The client address is the host of the direct connection, with any IPv6 zone ID removed. IPv4 and IPv4-mapped clients are keyed by the full address. IPv6 clients are keyed by the `/64` prefix. `trusted_proxies` lists IP addresses or CIDR prefixes. When the direct connection is a trusted proxy, the client address is the rightmost valid `X-Forwarded-For` address that is not itself a trusted proxy. Walking stops at the first hop that is not a valid IP, and the direct connection address is used. If that header is missing or contains no such address, the direct connection address is used. When no trusted proxies are configured, `X-Forwarded-For` is ignored.

`token_rate_limit` remains accepted as an alias for `limits.rate.token`. When `limits.rate.revoke` is unset, `token_rate_limit` also sets the `/revoke` rate. Setting both `token_rate_limit` and `limits.rate.token` is refused.

The limiter stores a bounded number of client addresses, drops entries older than one minute, and evicts the oldest address when the store is full.

## Dynamic client registration

```yaml
dcr:
  enabled: false
  redirect_uri_allowlist:
    - https://app.example.com/callback
  unused_expiry: 720h
  rate_limit: 10
```

Dynamic client registration is a legacy registration method. `dcr.enabled` defaults to `false`. An operator enables dynamic client registration by setting `dcr.enabled: true`. When `dcr.enabled` is `false` or omitted, `POST /register` answers 404, no registration is stored, and metadata does not list `registration_endpoint`.

`dcr.redirect_uri_allowlist` lists exact redirect URIs a registration may request. A loopback `http` URI is also accepted. Each value must pass the same URI rules as a static client redirect URI: `https`, or loopback `http`, with no fragment and no wildcard.

`dcr.unused_expiry` is a Go duration in whole seconds. The default is `720h` (30 days). A registered client that has had no successful token issuance for longer than this lifetime expires. After expiry, `/authorize` shows an error page and does not redirect.

`dcr.rate_limit` is the maximum number of `POST /register` requests allowed from one client IP in one minute. The default is `10`. An explicit `0` is refused. Excess requests receive 429 and `Retry-After`. The limiter tracks a bounded number of client addresses and evicts the oldest.

Registered clients are public clients. They are never pre-approved, so every sign-in shows the consent page. A cleanup removes expired registrations at least once every 24 hours.

## Client ID Metadata Documents

```yaml
cimd:
  mode: allowlist
  allowlist:
    - url: https://client.example.com/oauth.json
      redirect_uris:
        - http://127.0.0.1/callback
```

`cimd.mode` is `allowlist` or `pattern`. When `cimd.mode` is omitted, the mode is `allowlist`. Any other value, including `open`, is refused.

In `allowlist` mode a `client_id` that starts with `https://` is accepted only when it exactly equals an allowlist `url`. A redirect URI is accepted only when it is listed for that entry and listed in the fetched document.

In `pattern` mode the host of the CIMD URL must match one `cimd.patterns` entry. `*.example.com` matches `client.example.com` and does not match `evilexample.com`. A bare `*` pattern is refused.

```yaml
cimd:
  mode: pattern
  patterns:
    - "*.example.com"
```

## CORS

```yaml
cors:
  allowed_origins:
    - https://app.example.com
```

`cors.allowed_origins` lists browser origins that may read OAuth authorization server metadata and `/jwks`. When the list is omitted or empty, those responses send no `Access-Control-Allow-Origin` header. Other endpoints never send CORS headers. Each origin is `https`, or `http` on loopback, with no path, query, fragment, or userinfo.

## Signing keys

`poorter keys generate` creates the first signing key. `poorter keys rotate` is a two-step command:

1. When no next key exists, rotate creates a next key. The next key is published in `/jwks` and is not used for signing. The current signing key stays active.
2. When a next key already exists, rotate promotes that key to the signing key and retires the previous signing key. The retirement time is recorded in the same transaction.

A retired public key stays in `/jwks` for 10 minutes, the longest allowed access-token lifetime, and then drops out. Concurrent rotate commands are locked so the database never stores two signing keys or two next keys. The command prints only the key id and algorithm.

## Store

```yaml
store:
  driver: mysql
  dsn_env: POORTER_STORE_DSN
```

`store.driver` is `mysql` or `sqlite`. `store.dsn_env` names the environment variable that holds the DSN. The DSN can contain a password, so Poorter never prints it.

### MySQL TLS

The MySQL DSN must use the form `user[:pass]@tcp(host:port)/dbname[?params]` or `user[:pass]@unix(/path/to/mysql.sock)/dbname[?params]`. A legacy DSN without `/dbname` is refused.

MySQL connections to a remote host use TLS with certificate verification by default. A DSN that disables TLS, or that skips verification (`tls=false`, `tls=true`, `tls=skip-verify`, and the matching `ssl` values), is refused.

Plaintext is allowed only when the host is loopback (`localhost`, `127.0.0.1`, `::1`) or the DSN uses a unix socket. Local development and CI can keep using a loopback DSN such as `poorter@tcp(127.0.0.1:3306)/poorter`.

Example remote DSN, stored only in the environment:

```text
poorter@tcp(db.example.com:3306)/poorter
```

### SQLite files

A SQLite database file is created with mode `0600`. Journal and WAL files are kept at the same mode.

## Migrations

`poorter migrate` applies pending migrations and records each one in `poorter_schema_migrations` only after that migration fully succeeds.

Every table a migration names must start with `poorter_`. Comments are stripped first. A statement whose kind cannot be classified is refused.

MySQL auto-commits DDL. Each MySQL migration must therefore be one idempotent statement, such as `CREATE TABLE IF NOT EXISTS poorter_...` or `DROP TABLE IF EXISTS poorter_...`. A later `poorter migrate` can retry that statement safely if the previous run failed before the migration was recorded.
