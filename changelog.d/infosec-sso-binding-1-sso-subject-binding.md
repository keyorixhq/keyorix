### Security
- **SSO: the SSO subject is the identity (schema epoch 19).** An account now records the
  provider and subject that own it (`users.sso_provider`, `users.sso_subject`). A verified
  email binds an account with no owner, local or SCIM-provisioned, once; after that only
  that provider and subject sign in to it. A SCIM-provisioned account was entered by every
  trusted provider that asserted its address, and a bound account by any other subject of
  the same provider asserting the same address; both are now refused with the
  unknown-identity text and an `auth.sso_bound_elsewhere_refused` audit row. SCIM accounts
  with an administrator-tier role are no longer bound by email. New
  `POST /api/v1/users/{id}/unlink-sso` (users.write, admin-rank ceiling,
  `auth.sso_unlinked` row) removes a binding; an IdP migration that changes subjects needs
  it. Breaking: see the section "SSO account binding: the SSO subject is the identity (schema epoch 19)" in `docs/UPGRADING.md`.
- **SSO: an unverified email is not stored on a JIT account.** An account auto-provisioned
  from an id_token without `email_verified` (or a SAML assertion from a provider without
  `insecure_trust_saml_asserted_email`) gets no email of record, so it cannot hold another
  person's address. New per-provider `sso.providers[].insecure_idp_administers_email`
  (default off) keeps the old behaviour for an IdP whose users cannot change their address.
