## An auto-provisioning SSO provider with an administrator `default_role` refuses to start

Before: an `sso.providers[]` entry with `auto_provision: true` and `default_role: system_admin`
(or `super_admin`, `admin`, `project_admin`, or a custom role that carries the admin-bypass flag or
`roles.assign`) started, and every account the provider created at first sign-in got that role.

Now: the server does not start and prints
`sso provider "<name>": default_role <role> is an administrator-tier role and auto_provision is on, ...`.
`keyorix-server admin diagnose --config ./keyorix.yaml` shows the same text for the canonical names.

What to do before upgrading, for each provider the message names, one of:

- set `default_role` to a non-administrator role, for example `system_viewer`;
- set `auto_provision: false`, so only existing accounts can sign in through the provider.

Then grant administrator roles to the named accounts that need them explicitly. A provider with
`auto_provision: false`, or an `sso` section with `enabled: false`, is not checked.
