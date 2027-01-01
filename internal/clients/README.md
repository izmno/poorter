# Clients

This package resolves OAuth clients and matches redirect URIs.

Static clients come from the configuration file. A `client_id` that starts with `https://` is resolved as a Client ID Metadata Document. Other identifiers may be static clients or dynamically registered clients.

## Dynamic client registration

Dynamic client registration is a legacy registration method. `dcr.enabled` defaults to `false`. An operator enables dynamic client registration by setting `dcr.enabled: true`.

When registration is enabled, `POST /register` accepts a JSON body for a public client. The response contains a new `client_id` and never includes a `client_secret` or `registration_access_token`. Redirect URIs must be exact entries of `dcr.redirect_uri_allowlist`, or loopback `http` URIs. Each URI must use `https` or loopback `http`, and must not contain a fragment or a wildcard.

Registered clients are never pre-approved. Every sign-in shows the consent page. Unused registrations expire after `dcr.unused_expiry`, which defaults to 30 days. A cleanup removes expired registrations at least once every 24 hours. `POST /register` is limited to `dcr.rate_limit` requests per client address per minute, which defaults to 10.
