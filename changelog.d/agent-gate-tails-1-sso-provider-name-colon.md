### Security

- The server refuses to start when an SSO provider name (`sso.providers[].name`) contains `:`, and names the provider in the `Configuration is invalid` message. `:` separates provider and subject in an SSO account binding (`sso:<provider>:<subject>`), so a name such as `corp:x` could match accounts of the provider `corp`. Valid names are unchanged. If your configuration has such a name, rename the provider and the `/auth/sso/<name>/` path in its `redirect_url` or `acs_url` before upgrading; accounts already bound to the old name stay bound to it.
