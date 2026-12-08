## SSO-linked accounts can no longer sign in with a local password, TOTP or passkey

**What changes.** An account whose `external_id` starts with `sso:` is refused every local
sign-in: password, TOTP or recovery code, a passkey as second factor, and passwordless passkey
sign-in. Such an account was either created just-in-time by an SSO provider with
`auto_provision`, or is a local account that an SSO sign-in claimed by its verified email.
These accounts now sign in through their identity provider only, so disabling the user at the
IdP stops every new sign-in. Before this release the claimed account's old password (and any
TOTP or passkey it had) kept working after the IdP disabled the user. That was the local-login
part of SCIM-7 in `docs/security/threat-models/scim-and-sso-accounts.md`.

The refusal is the `401` that path already sends for a failed attempt (`Invalid credentials`
for a password, `Invalid or expired code` for TOTP, `Assertion failed or challenge expired` /
`Passwordless login failed` for passkeys), so it reveals neither whether the credential was
right nor that the account is SSO-linked. On the password path a right password is counted
toward the account lockout exactly like a wrong one; the TOTP and passkey refusals happen
before the code or assertion is checked.

**Exception: global administrators.** An SSO-linked account that holds a global administrator
role (directly or through a group) keeps local sign-in, as the break-glass for an IdP outage.
Because disabling such an administrator at the IdP does not end their local sign-in, the server
prints a `SECURITY:` line at startup naming each one (`name (id N)`), and
`admin validate --posture` prints the same list as a warning (not a counted deviation). When one
of them leaves, suspend them in Keyorix as well: `keyorix user suspend --id <id>`.

**Who is affected, and what to do before upgrading.**

- Users who signed in once with SSO and still use their old local password, TOTP or passkey
  for the web UI or the CLI must sign in with SSO from now on. List the affected accounts
  (read-only):

  ```sql
  SELECT id, username, external_id FROM users
   WHERE external_id LIKE 'sso:%' AND deleted_at IS NULL;
  ```

- An install that has since disabled its SSO provider, or whose IdP is unreachable, leaves
  those non-administrator users with no way to sign in. Re-enable the provider, or, for a user
  who should keep local sign-in, an administrator can recreate them as a local account.
- Make sure at least one administrator can sign in without the IdP: either a local
  (non-SSO) administrator or an SSO-linked global administrator (listed at startup).

**Not changed.** Sessions and personal access tokens that already exist are not revoked by this
release; an IdP disable still does not end them (see "Offboarding an SSO / JIT account" in
`docs/CONFIGURATION.md`). SCIM-provisioned accounts (a bare `externalId`, deactivated by SCIM
itself) and local accounts that never signed in through SSO are unaffected.

**Supersedes.** "Group 3: an SSO-claimed native account keeps its local password" in
`docs/CONFIGURATION.md` ("Offboarding an SSO / JIT account") no longer holds except for global
administrators, as described above; that section is updated when the fragments are next folded.
