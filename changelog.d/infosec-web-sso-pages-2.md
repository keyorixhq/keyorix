### Security

- Setup links are now `<base_url>/setup#<token>`: the token is in the URL fragment, which a browser never sends, so no server log, proxy log or Referer receives it. The setup page reads it with the new `POST /auth/setup/describe` (token in the body); `GET /auth/setup/{token}` is removed.
- `POST /auth/setup/describe` has a per-address failure budget: 20 failed lookups, then 429, then one more every 3 seconds (FABLE-INFOSEC-WEB-1 F14).

### Changed

- The SSO completion page moved from `/auth/sso/complete` to `/sso/complete`. The old `/auth/` page URLs answer the API's JSON 404; setup links sent before the upgrade stop working and must be resent (see the upgrade notes).
