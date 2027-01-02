### `oidc.issuers[].ca_bundle_file`

`oidc.issuers.ca_bundle_file` (string, path, default empty) is a PEM CA bundle for this one
federation issuer's JWKS fetch. It replaces `identity_providers.ca_bundle_file` for this entry and,
like it, is added to the system roots, never replacing them.

```yaml
oidc:
  enabled: true
  issuers:
    - name: prod-k8s
      issuer: https://kubernetes.default.svc
      jwks_uri: https://kubernetes.default.svc/openid/v1/jwks
      audiences: ["keyorix"]
      ca_bundle_file: /etc/keyorix/cluster-ca.pem
```

Empty uses the default bundle, or the system roots when no default is set. A missing, unreadable or
certificate-less file stops start-up with an error naming the entry (`oidc.issuers[0] ("prod-k8s")`).
Two entries with the same `issuer` and different bundles are refused. Only read when `oidc.enabled`
is true. See [docs/operator/sso-private-ca.md](../operator/sso-private-ca.md).
