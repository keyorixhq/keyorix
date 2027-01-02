# Identity providers behind a private CA (SSO and OIDC federation)

Keyorix talks HTTPS to your identity providers: the OIDC discovery document, the
token endpoint (the authorization-code exchange) and the key set (`jwks_uri`) of
every `sso.providers[]` entry, and the key set of every `oidc.issuers[]` entry. When
an IdP's certificate is signed by your organisation's own CA, give Keyorix that
CA with **`identity_providers.ca_bundle_file`**. Nothing else is needed: no
change to the host or the container image.

```yaml
identity_providers:
  ca_bundle_file: /etc/keyorix/idp-ca-bundle.pem
```

- **Added, never replacing.** The bundle is added to the system roots. IdPs with
  a public certificate keep working.
- **IdP requests only.** Only the requests listed above trust the bundle.
  Connectors, webhooks and notification sinks, LDAP, SAML metadata, the database
  and every other outbound request keep the system roots only. A CA you trust
  for your IdP does not become trusted for anything else.
- **Per entry when you need it.** `ca_bundle_file` on one `oidc.issuers[]` or
  `sso.providers[]` entry replaces the shared default for that entry (still
  added to the system roots). Entries without it use the default, or the system
  roots when no default is set.
- **Empty means unchanged.** Leave every `ca_bundle_file` unset and Keyorix
  behaves exactly as before: system roots only.

What the file must hold: the PEM certificates of the **issuing CA** (the root,
and the intermediate if the IdP does not send it), not the IdP's own server
certificate. Other PEM blocks in the file are ignored. The file is read once at
start-up; restart `keyorix-server` after changing it.

### Start-up refuses a bad bundle

The server does not start, and names the setting and the entry, when a bundle is
missing, unreadable, larger than 1 MiB, or holds no certificate. For example:

```text
identity-provider CA bundle: sso.providers[0] ("corp").ca_bundle_file (/etc/keyorix/corp-ca.pem) holds no certificate: ...
```

An entry is never skipped because of its bundle. The shared
`identity_providers.ca_bundle_file` is checked whenever it is set, even if SSO
and OIDC federation are both off. Two more configurations are refused: a
`ca_bundle_file` on a SAML provider (SAML metadata comes from
`idp_metadata_xml` / `idp_metadata_file`, never over this setting), and two
entries of one section for the same issuer with different bundles.

## Check it

```sh
keyorix-server admin validate
keyorix-server admin validate --posture
```

Both contact each IdP (run them from the server host or container) and print
one line per identity provider: which bundle it uses and whether the TLS chain
to it verified. No certificate content is printed.

```text
Identity providers (CA trust and TLS):
   • SSO provider "corp": trust: default bundle (identity_providers.ca_bundle_file /etc/keyorix/idp-ca-bundle.pem) added to the system roots; TLS to idp.corp.example: chain verified
   • OIDC issuer "prod-k8s": trust: system roots only; TLS to kubernetes.default.svc: chain NOT verified: ...
```

A provider that cannot be reached, or whose chain does not verify, is a warning:
the check does not fail because an IdP is down. A bundle the server would refuse
to start with fails `admin validate` (non-zero exit) and is a deviation in
`--posture`. At start-up, an SSO provider whose discovery fails is skipped and
logged by name with the reason; `GET /auth/sso/providers` then does not list it.

## Deployments

### Docker Compose

`docker-compose.yml` and `keyorix.docker.yaml` ship the setting commented out.
Put the CA file next to `docker-compose.yml` as `idp-ca-bundle.pem`, then
uncomment both lines together:

```yaml
# docker-compose.yml, service backend, volumes:
      - ./idp-ca-bundle.pem:/app/config/idp-ca-bundle.pem:ro
```

```yaml
# keyorix.docker.yaml
identity_providers:
  ca_bundle_file: /app/config/idp-ca-bundle.pem
```

### Kubernetes

Mount the CA file read-only into the server pod (a ConfigMap or Secret volume)
and point `identity_providers.ca_bundle_file` at the mounted path in the server
configuration.

### Host install

Copy the CA file somewhere the `keyorix-server` user can read, for example
`/etc/keyorix/idp-ca-bundle.pem`, and set the key.

## Recipes

Values in angle brackets are placeholders for your own hosts and names.

### Keycloak

```yaml
identity_providers:
  ca_bundle_file: /etc/keyorix/idp-ca-bundle.pem   # the CA that signed <keycloak-host>'s certificate
sso:
  enabled: true
  providers:
    - name: keycloak
      issuer: https://<keycloak-host>/realms/<realm>
      client_id: <client-id>
      redirect_url: https://<keyorix-host>/auth/sso/keycloak/callback
```

The issuer is the realm URL, without `/.well-known/openid-configuration`. If
Keycloak's front-end URL differs from the host Keyorix connects to, the
discovery document's `issuer` must still equal the configured `issuer`.

### AD FS (OpenID Connect)

```yaml
identity_providers:
  ca_bundle_file: /etc/keyorix/idp-ca-bundle.pem   # your AD CS root (and issuing CA)
sso:
  enabled: true
  providers:
    - name: adfs
      issuer: https://<adfs-host>/adfs
      client_id: <application-group-client-id>
      redirect_url: https://<keyorix-host>/auth/sso/adfs/callback
```

AD FS certificates usually come from an Active Directory Certificate Services
CA: export the root (and the issuing CA if AD FS does not send it) as
Base-64 X.509 and concatenate them into the bundle. AD FS over SAML is a
`type: saml` provider and takes no `ca_bundle_file`.

### Microsoft Entra ID through a TLS-inspecting proxy

Entra ID itself serves a publicly trusted certificate and needs no bundle. On a
network where outbound HTTPS goes through a proxy that re-signs it with a
corporate CA, put **that proxy's CA** in a per-entry bundle, so only the Entra
ID entry trusts it:

```yaml
sso:
  enabled: true
  providers:
    - name: entra
      issuer: https://login.microsoftonline.com/<tenant-id>/v2.0
      client_id: <application-client-id>
      redirect_url: https://<keyorix-host>/auth/sso/entra/callback
      ca_bundle_file: /etc/keyorix/<proxy-ca>.pem
```

### Kubernetes service-account issuer (OIDC federation)

```yaml
oidc:
  enabled: true
  issuers:
    - name: prod-k8s
      issuer: https://<cluster-issuer>
      jwks_uri: https://<cluster-issuer>/openid/v1/jwks
      audiences: ["keyorix"]
      ca_bundle_file: /etc/keyorix/<cluster-ca>.pem   # the cluster CA, for this issuer only
```

## Alternative: the operating-system trust store

You can instead add the CA to the trust store of the machine or image running
`keyorix-server`. That makes **every** outbound request of the process trust it,
not only identity-provider requests, so prefer `ca_bundle_file`. Restart the
server afterwards: the store is read when the process starts.

Debian / Ubuntu:

```sh
sudo cp <corp-root-ca>.crt /usr/local/share/ca-certificates/<corp-root-ca>.crt
sudo update-ca-certificates
```

RHEL / Rocky / Fedora:

```sh
sudo cp <corp-root-ca>.crt /etc/pki/ca-trust/source/anchors/
sudo update-ca-trust
```

Container image (Alpine-based, runs as UID 1001):

```dockerfile
FROM ghcr.io/keyorixhq/keyorix-server:<your version>
USER root
COPY <corp-root-ca>.crt /usr/local/share/ca-certificates/<corp-root-ca>.crt
RUN update-ca-certificates
USER 1001:1001
```

(Go also honours `SSL_CERT_FILE` / `SSL_CERT_DIR` on Linux, but they replace the
default bundle rather than add to it, and they apply to the whole process.)

## Not supported

None of these is accepted, and none is a workaround:

- Any option to skip certificate verification.
- `http://` issuers other than loopback, and `file://` issuers.
- Client certificates (mTLS) to the IdP.
- An "offline issuer" with no reachable discovery or key endpoint. A static key
  set from a file for one federated issuer is planned separately (ADR-075
  Decision 3); it is not part of this setting.

Air-gapped OIDC federation is tracked in
[ADR-075](../adr-075-airgap-oidc-federation.md).
