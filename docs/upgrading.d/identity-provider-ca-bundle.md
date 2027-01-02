## Private CA for identity providers: `identity_providers.ca_bundle_file`

**What is new.** An OIDC issuer (`oidc.issuers[]`) or OIDC SSO provider (`sso.providers[]`) whose
certificate is signed by a private CA no longer needs the CA in the operating-system trust store.
Set `identity_providers.ca_bundle_file` (shared default) or `ca_bundle_file` on one entry. The bundle
is added to the system roots and only identity-provider requests trust it. Nothing changes unless
you set it.

**Start-up checks.** A set `ca_bundle_file` that is missing, unreadable or holds no certificate stops
the server with an error naming the entry; so does a `ca_bundle_file` on a SAML provider, or two
entries for one issuer with different bundles.

**`admin validate` output.** `keyorix-server admin validate` and `--posture` now print an
"Identity providers (CA trust and TLS)" block: for each OIDC SSO provider and federation issuer,
which bundle it uses and whether the TLS chain verified. They now also probe `oidc.issuers[]` key
sets, which they did not before; an unreachable issuer is a warning, never a failure. A CA bundle
the server would refuse fails `admin validate` and is a deviation in `--posture`.

**If you added your IdP's CA to the OS trust store** (the earlier guidance in
`docs/operator/sso-private-ca.md`), it keeps working. Moving it to `ca_bundle_file` narrows that
trust to identity-provider requests. See [docs/operator/sso-private-ca.md](../operator/sso-private-ca.md).
