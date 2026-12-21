# SSO with an on-prem identity provider (private CA)

An OIDC identity provider on your own network works with Keyorix when the CA
that signed its HTTPS certificate is in the **operating-system trust store of
the machine running `keyorix-server`**. The server fetches the issuer's
`/.well-known/openid-configuration`, the token endpoint and the JWKS over HTTPS
and verifies the certificate against that store. Keyorix has no separate CA
setting for SSO.

## How to tell it is not working

- The server log names the provider and the reason at start-up, for example
  `SSO provider "corp" discovery failed: ... x509: certificate signed by unknown
  authority: the issuer's certificate is signed by a CA that is not in the server's OS trust store ...; skipping`,
  followed by `WARNING: SSO is enabled but only 0 of 1 configured provider(s) are usable`.
- `GET /auth/sso/providers` returns `[]` because a provider that fails discovery
  is skipped (the server still starts).
- `keyorix-server admin validate` and `keyorix-server admin validate --posture`
  print the same provider-named line (as a warning; they never fail on it). They
  contact the IdP, so run them from the server host or container.

## Add the CA to the trust store

Use the PEM file of the **issuing CA** (root or intermediate that signs the IdP
certificate), not the IdP's own certificate. Restart `keyorix-server` afterwards:
the trust store is read when the process starts.

### Host install (systemd or similar)

Debian / Ubuntu:

```sh
sudo cp corp-root-ca.crt /usr/local/share/ca-certificates/corp-root-ca.crt
sudo update-ca-certificates
```

RHEL / Rocky / Fedora:

```sh
sudo cp corp-root-ca.crt /etc/pki/ca-trust/source/anchors/
sudo update-ca-trust
```

### Container image

The server image is Alpine-based and runs as UID 1001, so build a small derived
image that adds the CA as root and drops back to the unprivileged user:

```dockerfile
FROM ghcr.io/keyorixhq/keyorix-server:<your version>
USER root
COPY corp-root-ca.crt /usr/local/share/ca-certificates/corp-root-ca.crt
RUN update-ca-certificates
USER 1001:1001
```

Run that image instead of the stock one. (Go also honours `SSL_CERT_FILE` /
`SSL_CERT_DIR` on Linux, but they replace the default bundle rather than add to
it, so a mounted file must then contain every CA the server needs.)

## Check it worked

```sh
keyorix-server admin validate --posture
```

No `SSO provider ... failed` warning, and `curl <server>/auth/sso/providers`
lists the provider.

## Not supported yet

Keyorix does not accept any of these today, and none of them is a workaround:

- An OIDC issuer whose certificate chains to a private CA that is **not** in the
  server's OS trust store.
- A static, locally supplied JWKS (a key file or inline keys instead of fetching `jwks_uri`).
- An "offline issuer": discovery and JWKS are always fetched from the live IdP.
- `http://` issuers other than loopback, `file://` issuers, and any option to skip
  certificate verification.

Full air-gapped OIDC is tracked separately (ADR-075).
