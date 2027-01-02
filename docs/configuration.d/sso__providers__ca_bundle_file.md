### `sso.providers[].ca_bundle_file`

`sso.providers.ca_bundle_file` (string, path, default empty) is a PEM CA bundle for this one OIDC
SSO provider's discovery, code exchange and JWKS requests. It replaces
`identity_providers.ca_bundle_file` for this entry and, like it, is added to the system roots, never
replacing them.

```yaml
sso:
  enabled: true
  providers:
    - name: corp
      issuer: https://idp.corp.example/realms/main
      client_id: keyorix
      redirect_url: https://keyorix.corp.example/auth/sso/corp/callback
      ca_bundle_file: /etc/keyorix/corp-ca.pem
```

Empty uses the default bundle, or the system roots when no default is set. A missing, unreadable or
certificate-less file stops start-up with an error naming the entry (`sso.providers[0] ("corp")`).
Setting it on a `type: saml` provider is refused (SAML metadata is not fetched over this setting),
as are two OIDC entries with the same `issuer` and different bundles. Only read when `sso.enabled`
is true. See [docs/operator/sso-private-ca.md](../operator/sso-private-ca.md).
