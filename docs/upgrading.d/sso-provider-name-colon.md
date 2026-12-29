## SSO provider names may not contain `:`

A configured `sso.providers[].name` that contains `:` now stops the server at startup
(`sso: provider name(s) contain ":" ...`, naming the provider). Before, such a name was
accepted, but the name is part of the SSO account owner key `sso:<provider>:<subject>`,
so a provider `a:b` and a provider `a` could claim the same accounts.

What to do: rename the provider to a name without `:` (letters, digits, `-`, `_`, `.`).
The provider name is also the `{name}` in `/auth/sso/{name}/...` URLs and in the
`KEYORIX_SSO_<NAME>_CLIENT_SECRET` variable, so update the IdP's redirect URL and the
secret's variable name with it. Accounts bound through the old name must be re-linked
to the new one (`POST /api/v1/users/{id}/unlink-sso`, then sign in through the renamed provider).
