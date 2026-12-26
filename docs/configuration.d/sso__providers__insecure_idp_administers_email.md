### `sso.providers.insecure_idp_administers_email`

`sso.providers[].insecure_idp_administers_email` (bool, default `false`) says that this
identity provider administers the email addresses it asserts, so an address it sends
without proof of verification may still be stored on an account it creates just in time.

```yaml
sso:
  providers:
    - name: okta
      auto_provision: true
      insecure_idp_administers_email: true
```

With the key off (the default), an account that `auto_provision` creates from an
assertion whose email is not verified gets **no email of record**: the provider and
subject alone identify it. "Not verified" means an OIDC id_token without
`email_verified: true` (several enterprise IdPs omit the claim), or any SAML assertion
from a provider without `insecure_trust_saml_asserted_email`. An administrator can set
the address later (`keyorix user update`). Without this rule, an IdP user whose token
carried a colleague's address held that address in Keyorix, and its real owner could no
longer get an account or bind one by it.

With the key on, the asserted address is stored on the new account, as before this key
existed. Turn it on only when users cannot choose or change their own address at the IdP.

The key never lets an unverified address find or bind an existing account; only a
verified email does that, once, for an account with no SSO owner (see "SSO account
binding" in the upgrade note `docs/upgrading.d/sso-subject-binding.md`). With the key on,
the server logs a `SECURITY:` line at start-up naming the setting, and it is reported
among the insecure settings in effect.
