# How to: sign in with your identity provider (OIDC)

This page takes a Keyorix server from "password logins only" to "people sign in
through your OIDC identity provider (IdP)". For SAML 2.0 see
[saml-sso.md](saml-sso.md). For an IdP whose certificate is signed by your own CA see
[operator/sso-private-ca.md](operator/sso-private-ca.md); this page does not repeat it.

**How this page was checked.** Every step below was run on a Keyorix server built from
`main` (SQLite) against a throwaway OIDC provider on loopback, driven with curl. The
refusal texts in the tables are copied from those runs. The administrator-tier refusal,
group and role mapping, SCIM offboarding and the suspended-account refusal (below) were run
the same way on SQLite; all but those two were repeated on PostgreSQL. Two things were **not verified against a real IdP**: the claims your IdP
sends (`email`, `email_verified`, `groups`) and the browser rendering of the page the user
lands on, which needs the web UI build. Steps that need your IdP's own console say so.

## Prerequisites

- Keyorix served over HTTPS at a public address users can reach, for example
  `https://keyorix.example.com`. The callback cookie is `__Host-`-prefixed over HTTPS and
  the IdP will redirect the user's browser back to this address.
- An OIDC IdP that offers discovery (`<issuer>/.well-known/openid-configuration`), signs
  ID tokens with an asymmetric algorithm (RS256, ES256, ...) and supports the
  authorization-code flow with PKCE. The issuer must be `https`. (`http` is accepted only
  for `localhost`/loopback, for testing.)
- The Keyorix server can reach the issuer over HTTPS: discovery, the token endpoint and
  the JWKS are fetched by the **server**, not the browser.
- The users already exist in Keyorix, or you turn on `auto_provision` (see below).
- An admin session on Keyorix, to read audit rows and unlink accounts.

## 1. Register Keyorix at the IdP

In the IdP, create an OIDC "web application" client with:

| IdP setting | Value |
|---|---|
| Redirect / callback URL | `https://keyorix.example.com/auth/sso/<name>/callback` |
| Grant type | Authorization code (PKCE S256 is used automatically) |
| Scopes | `openid`, `email` (and `profile`; add the groups scope if you use group sync) |
| Client authentication | Client secret (HTTP Basic or POST body both work) |

`<name>` is the provider name you choose in Keyorix's config below. It is part of the
URL, so pick it once. Copy the client ID and client secret.

## 2. Configure Keyorix

Add this to `keyorix.yaml`:

```yaml
sso:
  enabled: true
  providers:
    - name: corp                      # appears in the callback URL
      issuer: https://idp.example.com # exactly the "issuer" the IdP's discovery document returns
      client_id: keyorix-prod
      redirect_url: https://keyorix.example.com/auth/sso/corp/callback
```

Do not write the client secret into the YAML (a `client_secret:` key exists, but the
environment is preferred). Put it in the environment of the server process, named after
the provider in upper case:

```sh
KEYORIX_SSO_CORP_CLIENT_SECRET=<client secret from the IdP>
```

Like Keyorix's other secrets it also accepts the `_FILE` form
(`KEYORIX_SSO_CORP_CLIENT_SECRET_FILE=/path/to/file`); the environment form is the one
run in this walk. See [CONFIGURATION.md](CONFIGURATION.md) (`sso`). Required keys per provider: `name`,
`issuer`, `client_id`, `redirect_url`. The optional keys (`scopes`,
`token_endpoint_hosts`, `auto_provision`, `default_role`, `group_sync`,
`groups_claim`, `group_role_map`, `insecure_idp_administers_email`,
`scim_offboarding`) are described in the same section.

`redirect_url` must be exactly `<public address>/auth/sso/<name>/callback` and must
match what you registered at the IdP, character for character.

### A misspelled key is refused, not ignored

Every key was checked against the config loader. An unknown key stops the server at
start. With `clientid:` instead of `client_id:`:

```
Failed to load configuration: failed to unmarshal config: yaml: construct errors: line 297: unknown key "clientid" under sso.providers[] (check its spelling and section in docs/CONFIGURATION.md)
keyorix-server: exit 78 (operator action required): the configuration or key material was refused; ...
```

### Check before you restart

Run this on the server host (or in the container). It contacts the IdP the same way the
server does at start and prints one line per provider that would be skipped:

```sh
keyorix-server admin validate
```

A provider that fails is **skipped, and the server still starts**; it is simply missing
from `GET /auth/sso/providers`. The line tells you why:

| Line under "SSO providers" | Cause |
|---|---|
| `issuer "http://idp.example.com" must use https (http is allowed only for localhost): it is skipped ...` | Issuer is plain `http` on a non-loopback host. |
| `discovery failed: Get "https://.../.well-known/openid-configuration": dial tcp ...: connection refused: it is skipped ...` | IdP unreachable from the server (DNS, firewall, proxy). |
| `discovery failed: ... x509: certificate signed by unknown authority ...` | Private CA: see [operator/sso-private-ca.md](operator/sso-private-ca.md). |
| `is misconfigured (issuer, client_id and redirect_url are required): it is skipped ...` | One of those three keys is empty. |

`validate` does **not** catch a wrong or missing client secret: the provider looks
healthy and the failure only shows when someone signs in (see the troubleshooting table).

Restart the server, then confirm the provider is live:

```sh
curl -s https://keyorix.example.com/auth/sso/providers
# {"data":{"providers":["corp"]},"success":true}
```

## 3. Sign in

Send users to `https://keyorix.example.com/auth/sso/corp/login`. The server answers
`302` to the IdP's authorize URL (with `state`, `nonce` and a PKCE challenge) and sets a
short-lived cookie, `__Host-kx_sso_bind`, that ties the attempt to that browser. After
the user authenticates, the IdP sends the browser back to the callback, and Keyorix:

1. checks the binding cookie,
2. exchanges the code at the IdP's token endpoint,
3. verifies the ID token (signature, issuer, audience equals `client_id`, expiry,
   nonce, subject),
4. finds or creates the Keyorix account (next section),
5. sets the session cookies `kx_session` and `csrf_token` (HttpOnly) and redirects to
   `/sso/complete`.

The result, success or failure, is in the **URL fragment** of that last redirect. On
success it carries only the session expiry times:

```
https://keyorix.example.com/sso/complete#absolute_expires_at=...&expires_at=...
```

The session itself is in the cookies, not in the URL. On failure the fragment carries
`error=<text>` (see the troubleshooting table). The HTTP status of that redirect is
`302` in every case, so check the fragment, not the status.

### MFA still applies

With the default `security.require_mfa: true`, a person who just signed in through SSO
has a session but is **not** yet let in: `GET /api/v1/auth/profile` works and lists
`"pending_steps":["enroll_mfa"]`, while secrets and projects answer

```
403 {"error":"MFAEnrollmentRequired","message":"This deployment requires multi-factor authentication. Enrol MFA to continue.","pending_steps":["enroll_mfa"]}
```

until the person enrols a Keyorix authenticator (`POST /api/v1/auth/mfa/enroll`; the web
UI does this as its first-login step). This was checked with a session created by SSO.
Setting `require_mfa: false` removes it but is a deliberate security downgrade; decide
that for the deployment, not for the SSO rollout.

## Which Keyorix account does a sign-in land on?

These are the rules the server applies, in order (verified by running each case, except
where marked *read from code*):

1. **Already linked.** An account bound to this provider and this IdP subject (`sub`)
   signs in. The email claim is not consulted.
2. **First sign-in, existing account, verified email.** If the IdP says
   `email_verified: true` and the email equals an existing Keyorix account that has no SSO
   identity yet, that account is bound to this `sub` and signed in. An `auth.sso_linked`
   audit row records it.
3. **Email not verified, or `email_verified` absent.** No email match is attempted. The
   sign-in is refused with "no Keyorix account matches this SSO identity" (same text as an
   unknown user).
4. **Unknown user.** With `auto_provision: false` (the default) the sign-in is refused
   with the same text. With `auto_provision: true` the account is created on first
   sign-in (an email claim is required): the username is the part of the email before `@`
   (`carol@example.com` becomes `carol`), the role is `default_role` (default
   `system_viewer`), and the account still owes MFA enrolment as above. An administrator-tier
   `default_role` (`super_admin`, `admin`, `system_admin`, `project_admin`, or a role with
   the admin-bypass flag or `roles.assign`) with `auto_provision: true` stops the server
   from starting; grant administrator roles to named accounts explicitly instead.
5. **Account already bound to a different `sub` (or provider).** Refused with the same
   text, even if the email matches and is verified, and an audit row
   `auth.sso_bound_elsewhere_refused` and a `SECURITY:` log line are written. Someone with
   the right role must unlink the account first
   (`POST /api/v1/users/{id}/unlink-sso`); then the next sign-in links again.
6. **Administrator accounts are never bound by email.** The first link of an admin-tier
   account by email is refused with the same text as an unknown user, nothing is bound,
   and `auth.sso_link_admin_refused` is written. Run: the IdP sent the verified email of
   the `admin` account, and the callback answered
   `#error=no Keyorix account matches this SSO identity`. Do not plan on email matching to
   bring an administrator onto SSO; keep admins on password and MFA.

"Refused" text is deliberately the same for unknown, unverified, bound-elsewhere and
administrator accounts: the user cannot use the login form to learn which accounts exist.
Operators read the reason from the audit log and the server log.

## Groups, roles and SCIM offboarding

Run against a provider with `group_sync: true`, `groups_claim: groups`,
`group_role_map: {idp-auditors: system_auditor, idp-admins: system_admin}` and
`scim_offboarding: true`, and a second provider with `auto_provision: true` and
`default_role: system_auditor`.

- **A mapped group gives the role, dropping it removes the role.** A sign-in with
  `groups: ["idp-auditors"]` assigned `system_auditor` (`role.assigned`,
  `auth.sso_roles_synced` `+1/-0`); the next sign-in with `groups: []` removed it
  (`role.removed`, `+0/-1`). Native group memberships follow the same way
  (`auth.sso_groups_synced`, `group.member_added` / `group.member_removed`).
- **A group with no mapping does nothing.** An unmapped group name in the claim changed no
  role and no membership.
- **A missing claim changes nothing; an empty list clears.** A token without a `groups`
  claim left roles and memberships as they were. A token with `groups: []` removed every
  mapped role and membership.
- **A mapping to an administrator role is refused.** `idp-admins: system_admin` granted
  nothing: the sign-in succeeded and the audit row says `1 admin-tier role grant(s)
  refused (IdP group mapping cannot grant admin)`. The same applies to any role that
  carries `roles.assign`. Map groups to a non-administrator role such as `system_auditor`
  or a custom role, and keep administrators on password and MFA.
- **`default_role` applies to an account created on first sign-in** (`auto_provision`),
  and to nothing else: the JIT user got `system_auditor` (`auth.sso_jit_provisioned`).
- **SCIM offboarding.** With `scim_offboarding: true` on the provider, a SCIM
  `PATCH .../scim/v2/Users/<id>` with `active: false` on an `sso:<provider>:<sub>`
  account deactivated it (`scim.user_updated`, "SCIM deactivated user ... (sso provider
  mock, scim_offboarding)"), and the user's next SSO sign-in was refused with the generic
  `an internal error occurred` text (server log: `account suspended`). The same request
  for an account of a provider without `scim_offboarding` answered `404`. That account
  had signed in through this IdP before. An account that never did (no SSO identity
  bound yet) and is deactivated or suspended is not bound by its email at all: the
  sign-in is refused with `no Keyorix account matches this SSO identity`, the same text
  as an unknown address, and audited as `auth.sso_login_refused` (reason
  `account_not_active`). Run on SQLite with a loopback mock IdP: a suspended user whose
  email matched a verified IdP email got `/sso/complete#error=no+Keyorix+account+matches+this+SSO+identity`,
  exactly what an unknown verified email got. The audit row read "SSO login via provider
  mock refused for existing user 2: account_not_active; the identity was not linked by its
  verified email because the account may not sign in (suspended, deactivated or
  login-blocked)". No `auth.sso_linked` row was written and the user's `external_id`
  stayed empty. An active, never-linked user with the same kind of email was bound
  (`auth.sso_linked`, "first federation"); once that user was suspended, the next
  sign-in through the now-linked identity got the generic internal-error text.

Not run here: a real SCIM client (Entra ID or Okta provisioning). SCIM `PUT` and `DELETE`,
re-activation, and what happens to every credential the user held (sessions, PAT, step-up
grant, shares, an open audit stream, machine tokens) are in
[the SCIM offboarding walk](howto-scim-offboarding-walk.md).

## Troubleshooting

Every message below was produced by a real run. "Fragment" means the text after
`/sso/complete#error=` (URL-decoded).

| What the user sees (fragment) | What happened | Where to look / what to do |
|---|---|---|
| `no Keyorix account matches this SSO identity` | Unknown user with `auto_provision: false`; or email not verified / absent; or the account is bound to another IdP subject; or the matching account was never bound to an SSO identity and may not sign in (suspended, deactivated by SCIM or an administrator); the identity is not bound to it | Audit log (`auth.sso_bound_elsewhere_refused`, `auth.sso_link_admin_refused`, `auth.sso_login_refused` with reason `account_not_active`); server log `SECURITY:` line. Fix the IdP's `email_verified`, create the user, turn on `auto_provision`, reactivate the account, or unlink. |
| `This sign-in was not started in this browser. Start it again from the login page.` | Callback opened in a browser that did not start the flow (different browser, cookies blocked, binding cookie expired after 10 minutes, e.g. link opened from a mail client's built-in browser) | Start again from `/auth/sso/<name>/login` in the same browser. The pending attempt is not consumed, so the original browser can still finish. |
| `invalid or expired login state` | The callback URL was used twice (back button, reload), or took longer than the state lifetime | Start again from the login page. |
| `missing code or state` | The callback was called without `code` or `state` | The IdP's redirect is wrong; check the redirect URL registered at the IdP. |
| `an internal error occurred; please try again or contact support if the problem persists` | A token-side failure the server does not show the user. Seen for: ID-token `nonce` mismatch, audience not equal to `client_id`, code already used or invalid (`invalid_grant`), wrong or missing client secret (`invalid_client`), and an account that had already signed in through this IdP and was then suspended or deactivated by SCIM (log: `account suspended`) | **Read the server log.** It names the provider and the failed check, for example `Error completing SSO login via provider "corp": id_token nonce mismatch` or `authorization-code exchange failed`. Then: wrong secret, check `KEYORIX_SSO_<NAME>_CLIENT_SECRET` is set in the server's environment and restart; audience, check `client_id`; exchange failed, check the secret and that the redirect URL at the IdP matches exactly. |
| `SSO login failed` | The IdP itself returned an `error` the server does not echo | The IdP's own log. |
| Login URL answers `400 {"message":"unknown SSO provider"}` | Provider name not in `/auth/sso/providers` (skipped at start, or typo in the URL) | `keyorix-server admin validate` and the table in section 2. |
| Server exits 78 at start | Config refused, for example an unknown key | The error names the key and line. |

Notes:

- The server log is written in blocks when it goes to a file or pipe, so a line may
  appear a little after the failure. Follow it with your service manager's log viewer.
- The server never shows the IdP's raw error text to the user, and never shows the
  token-side causes above. That is why the log is the first place to look.

## What this page does not cover

- Group and role mapping and SCIM offboarding: run as described in "Groups, roles and SCIM
  offboarding" above; **not verified against a real IdP or a real SCIM client**. All keys
  are in [CONFIGURATION.md](CONFIGURATION.md) (`sso`).
- A real IdP: the flow above ran against a throwaway provider. **Not verified against a real IdP** (Entra ID, Okta, Keycloak, Google Workspace, ...). Their consoles, claim
  names and whether they send `email_verified` differ. **Pending e2e VM.**
- The private-CA case: [operator/sso-private-ca.md](operator/sso-private-ca.md).
- PostgreSQL: the walk ran on SQLite, and the administrator-tier refusal, group and role
  mapping and the `default_role` sign-in were repeated on PostgreSQL with the same texts
  and the same audit rows. SCIM offboarding was run on SQLite only.
