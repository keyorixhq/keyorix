### `identity_providers.ca_bundle_file`

`identity_providers.ca_bundle_file` (string, path, default empty) is a PEM file of CA certificates
that Keyorix adds to the system roots for its requests to identity providers: OIDC discovery, the
authorization-code exchange and the JWKS of every `sso.providers[]` OIDC entry, and the JWKS of
every `oidc.issuers[]` entry. Set it when an IdP's certificate is signed by your organisation's
private CA.

```yaml
identity_providers:
  ca_bundle_file: /etc/keyorix/idp-ca-bundle.pem
```

The bundle is added to the system roots, never replacing them, and only identity-provider requests
trust it: connectors, webhooks, notification sinks, LDAP, SAML metadata and the database keep the
system roots. An entry's own `ca_bundle_file` (`oidc.issuers[].ca_bundle_file`,
`sso.providers[].ca_bundle_file`) replaces this default for that entry. Empty leaves behaviour
unchanged (system roots only).

The file is read once at start-up. The server refuses to start, naming this key and the path, when
the file is missing, unreadable, larger than 1 MiB or holds no certificate; it is checked whenever
it is set, even with SSO and OIDC federation off. `keyorix-server admin validate` prints, per
identity provider, which bundle is used and whether the TLS chain verified. Recipes:
[docs/operator/sso-private-ca.md](../operator/sso-private-ca.md).
