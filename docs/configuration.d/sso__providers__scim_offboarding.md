### `sso.providers.scim_offboarding`

`sso.providers[].scim_offboarding` (bool, default `false`) lets SCIM offboard this
provider's SSO accounts: the accounts it created just in time, and native accounts
claimed by a sign-in through it (`external_id` = `sso:<provider>:<sub>`). Without it SCIM
refuses those accounts, so an IdP disable leaves their sessions and PATs working (see
"Offboarding an SSO / JIT account").

```yaml
sso:
  providers:
    - name: okta
      scim_offboarding: true
```

With the key on, for that provider's accounts only:

- SCIM `PUT`/`PATCH` with `active=false` deactivates the account. Login is blocked, and
  every session, step-up grant and PAT is revoked in the same transaction, as for an
  account SCIM created. A `PUT` may repeat the stored email (any letter case) and any
  `displayName`; neither is written.
- SCIM `DELETE` deprovisions and soft-deletes the account, with the same revocation.
- `GET /scim/v2/Users/{id}` and the `userName eq` filter return the account, so the IdP
  can find the id it deactivates. The unfiltered list does not.
- Everything else stays refused, as a 404: an email or `displayName` change, a
  deactivation that names a different email, `active=true` (reactivation stays an
  administrator action: `keyorix user reactivate --id <id>` clears the deprovisioned state,
  then `keyorix user update --id <id> --active true`; the revoked PATs stay revoked), and
  SCIM group membership. A SCIM
  token can therefore disable these accounts but never rebind or take one over.
- The last-administrator guard applies: SCIM never deactivates or deletes the install's
  last administrator.

The audit row is the usual `scim.user_updated` or `scim.user_deprovisioned`, with the
provider named in the description. The key is read at startup and does not need the
provider's discovery to succeed. It is ignored, with a `SECURITY:` log line, for a
provider whose name contains `:` or is another provider's name followed by `:`.

Turn it on when your IdP pushes SCIM deactivations and you want them to offboard SSO
users. Keep it off when the SCIM token is less trusted than the IdP itself: with it on,
whoever holds the token can disable these accounts.
