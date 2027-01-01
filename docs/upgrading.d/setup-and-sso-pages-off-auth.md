## Setup links and the SSO completion page moved off `/auth/`

Setup links (account setup, password reset, invitation accept) now have the form
`<base_url>/setup#<token>`. The token is in the URL fragment, which a browser never sends, so
no server log, proxy log or Referer sees it. The setup page reads it from the fragment, removes
it from the address bar, and asks the server about it with `POST /auth/setup/describe` (token in
the JSON body). `GET /auth/setup/{token}` is gone.

After an OIDC callback or a SAML ACS, the browser now lands on `<scheme>://<host of the
callback or acs_url>/sso/complete` instead of `/auth/sso/complete`. Nothing changes at the IdP:
the redirect URI (`/auth/sso/<name>/callback`) and the ACS URL (`/auth/saml/<name>/acs`) you
registered stay the same. The `acs_url` row in `docs/CONFIGURATION.md` still names the old
landing path until the next documentation fold.

**Links sent before the upgrade stop working.** `<base_url>/auth/setup/<token>` and
`/auth/sso/complete` now answer the API's JSON 404. A link lives
`credential_delivery.setup_token_ttl` (24 h by default), so only links issued in the last day
are affected, and the token itself is still valid until it expires. Send a new link:

- an account setup or admin-required password reset: `keyorix user resend-setup-link --id <user-id>`
  (or `POST /api/v1/users/{id}/resend-setup-link`, or **Resend setup link** on the user's page in
  the web UI);
- an invitation: `keyorix invite resend --id <invitation-id> --project <project>`;
- a password reset requested through `POST /auth/password-reset`: request it again.

Resending invalidates the old link.

**Lookups are now limited per address.** `POST /auth/setup/describe` allows 20 failed lookups
(a dead token, or a malformed body) per client address, then answers 429, and allows one more
every 3 seconds. A lookup of a live link never counts. Behind a proxy, the address is the one
the server sees after its trusted-proxy handling; a single egress address shared by many users
shares one budget.

If you run your own reverse proxy in front of the web UI: `/setup` and `/sso/complete` are
ordinary SPA paths and need no special route. Masking rules for `/auth/setup/` paths are still
useful for links sent before the upgrade (see `docs/operator/proxy-access-logs.md`).
