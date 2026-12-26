## SSO account binding: the SSO subject is the identity (schema epoch 18)

**What changed.** An account now records the SSO identity that owns it, the provider and
the subject (new columns `users.sso_provider` and `users.sso_subject`, schema epoch 18).
An SSO login finds its account by that owner first. A verified email (OIDC
`email_verified: true`, SAML `insecure_trust_saml_asserted_email`) is used **once**: to
bind an account that has no SSO owner yet, a local account or one SCIM provisioned. After
that only the bound provider and subject enter the account.

Before, two cases let a different identity in:

- an account SCIM provisioned (its `externalId` is the IdP's, not `sso:...`) was never
  bound, so every trusted provider that asserted its address signed in to it;
- an account bound to one subject was entered by another subject of the same provider that
  asserted the same address.

Both are now refused. The browser gets the same text as an unknown identity ("no Keyorix
account matches this SSO identity"), so the refusal does not reveal that the account
exists. The audit log gets an `auth.sso_bound_elsewhere_refused` row (failed), and the
server log a line naming the account id, the provider and the reason, never the address
or the subject:

```
SECURITY: SSO login via provider <name> refused for existing user <id>: the account is bound to another SSO provider; an administrator unlink (POST /api/v1/users/<id>/unlink-sso) is required before another identity can bind it
```

The SCIM `externalId` is kept: binding a SCIM account writes only the owner columns, so SCIM
goes on managing it. Accounts bound before this release (their `external_id` is
`sso:<provider>:<subject>`) are read as bound to that identity; nothing is backfilled.

**Unlink.** An administrator removes an account's SSO owner with

```
curl -X POST -H "Authorization: Bearer $TOKEN" https://keyorix.example.com/api/v1/users/<id>/unlink-sso
```

It needs `users.write` and the admin-rank ceiling (an administrator cannot unlink an account
that holds a role above their own), writes an `auth.sso_unlinked` row with the administrator
as actor, and answers `409` when the account has no SSO owner. The next SSO login with the
account's verified email binds it again. Unlink does not end the account's sessions; suspend
the account as well if the old identity must lose access now. An account whose `external_id`
is in the `sso:` scheme (every account bound by SSO and every JIT-created account) keeps a
placeholder `sso::unlinked:<id>` there: it stays SSO-managed, with no local-password sign-in
and no administrator password reissue, until an SSO login binds it again. Unlink never turns
an account into a local one.

**An IdP migration that changes subjects needs an unlink.** When you move to a new IdP, or
the IdP reissues subjects (a new tenant, a NameID format change), every bound account is
bound to the old subject, and the new one is refused. Unlink each affected account before
its users sign in through the new provider (`GET /api/v1/users` lists them; the owner is
not in the list output, so unlink every SSO user of the old provider).

**SCIM accounts with an administrator-tier role are not bound by email.** The
administrator rule of the earlier release (an IdP may not take over an account that holds
an administrator-tier role through an email match) now covers SCIM-provisioned accounts
too, because signing a SCIM account in by email is now a binding. A SCIM-provisioned
administrator who signed in through SSO before this release has no SSO owner recorded,
so their next SSO login is refused with an `auth.sso_link_admin_refused` row. To let such an
administrator sign in by SSO, either remove the administrator-tier role, let them sign in
once (this binds the account), and grant the role again; or give them a separate,
non-administrator SSO account and keep the administrator account for administration.

**Unverified email on new accounts (`insecure_idp_administers_email`).** An account
`auto_provision` creates from an assertion whose email is not verified (an OIDC id_token
without `email_verified`, or any SAML assertion from a provider without
`insecure_trust_saml_asserted_email`) now gets no email of record, so it can no longer hold
another person's address. Before, it stored the asserted address. If your IdP sends no
`email_verified` claim but users cannot change their own address there, set
`sso.providers[].insecure_idp_administers_email: true` for that provider to keep the old
behaviour (see `docs/configuration.d/sso__providers__insecure_idp_administers_email.md`).
Accounts created before the upgrade keep their address.

**Rolling upgrade and downgrade.** The compatibility floor stays 16: an epoch-16 or epoch-17 replica
ignores the new columns and applies the old rule for as long as it runs, so the new rule
holds once every replica runs this release. A downgrade to epoch 16 or 17 keeps working; accounts
bound while on epoch 18 then behave as before (a SCIM account bound only in the new columns
is again unbound for the older binary).
