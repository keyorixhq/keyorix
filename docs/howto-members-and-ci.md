# Add a member and a CI identity

Two things every team does in the first week: give a colleague access to a project, and give
a CI job a token that can read (or write) that project's secrets. Both are a role in a
project. This page has the exact commands, what to expect, and which steps the web UI can do.

**You need:** a running server, the `keyorix` CLI logged in as an administrator of the
project (a project admin, or an install administrator; see
[getting-started.md](getting-started.md) for the login), and the project name. The examples
use a project called `payments`. There is no single `project member add` command: a member is
a user with a role in that project, so you either assign a role to an existing user or send an
invitation.

The roles you can give in a project (`keyorix rbac list-roles` prints them with where each can
be granted):

| Role | What it can do in the project |
|---|---|
| `project_viewer` | Read secrets |
| `project_auditor` | Read secrets, read the project's audit log |
| `project_developer` | Read, write and delete secrets |
| `project_admin` | Everything above, plus manage members and roles |

Start with the smallest role that does the job. You can always grant more later. (`list-roles`
also prints `project_agent` and `project_agent_static_values`; those are for AI assistants, see
[howto-enable-mcp.md](howto-enable-mcp.md).)

## Add a person

### The person already has an account

```bash
keyorix rbac assign-role --user alice@example.com --role project_developer --project payments
```

It prints `Successfully assigned role 'project_developer' to user 'alice@example.com' in
project 'payments'`. For access that ends by itself (a contractor, an emergency), add
`--ttl 4h`; the grant stops working after that time. Check the result:

```bash
keyorix rbac list-user-roles --user alice@example.com
```

If the email has no account, the command stops with `user "alice@example.com" not found`. Use
one of the two routes below.

### The person has no account yet: invite them

```bash
keyorix invite send --project payments --email bob@example.com --role project_developer
keyorix invite list --project payments        # STATE is "pending" until it is accepted
```

The invitation lasts 14 days. The person gets a single-use link and sets their own password
when they accept. **The link is sent by the server, so the server needs `credential_delivery`
configured** (an SMTP relay, or `out_of_band` mode that prints the link for you to pass on;
see [CONFIGURATION.md](CONFIGURATION.md#credential_delivery)). On a server set up only as in
the getting-started page that block is empty. Then `invite send` still creates the invitation
but ends with:

```text
Error: but the setup link could not be delivered: Validation error: credential_delivery.base_url is required to issue a setup link

The server has no credential_delivery.base_url (its public URL) in its keyorix.yaml, so it cannot build a setup link. Set it, restart the server, then reissue the link:
  keyorix invite resend --project payments --id 8
With no mail relay configured the link is then printed for you to pass on instead of emailed (credential_delivery.mode defaults to auto). See docs/CONFIGURATION.md#credential_delivery.
To give the person access without email, create their account and assign the role instead (docs/howto-members-and-ci.md): keyorix user create --one-time-password, then keyorix rbac assign-role.
```

The command prints the id of the invitation it created (`Invitation created: id=8 ...`); `invite
list` shows it too. Set `credential_delivery.base_url` in `keyorix.yaml` (for example
`base_url: https://keyorix.example.com`), restart the server, then run the resend. With no mail
relay configured the resend does not fail: it prints the link for you to pass on (exit 0):

```text
$ keyorix invite resend --project payments --id 8
Invitation link reissued for invitation 8.
Setup link (relay this to bob@example.com securely — it is single-use and expires):
  https://keyorix.example.com/setup#kx_setup_<token>
```

`base_url` only sets the start of that link: it is the server's public URL, followed by
`/setup#` and a single-use token. The token sits after the `#`, so a browser never sends it to
the server in the page request. `invite send` run after the restart behaves the same way
(`Invitation sent: id=...`, then the same `Setup link` lines).

With an SMTP relay configured (`credential_delivery.mode: smtp` and a `smtp` block), the link is
mailed and not printed: `invite send` and `invite resend` end with `Setup link delivered to
bob@example.com via smtp.`. The mail contains the link built from `base_url`
(`https://keyorix.example.com/setup#kx_setup_<token>`, in both the text and the HTML part).
A resend invalidates the earlier link: the setup page asks the server to describe the old token
and gets `410 Gone` ("This setup link is no longer valid"), so only the link in the new mail
works. (A link in the old `/auth/setup/<token>` shape no longer reaches a page at all: the
server answers a JSON `404`, see
[upgrading.d/setup-and-sso-pages-off-auth.md](upgrading.d/setup-and-sso-pages-off-auth.md).)
Resends are throttled: a second one less than 60 seconds after the previous link was issued
fails with `please wait before requesting another setup link (HTTP 429)`, after the CLI has
printed three `the server is busy (HTTP 429); waiting…` retry lines; wait a minute and run it
again. (Run natively against a
SQLite server and a loopback SMTP listener; the first mode, no relay, was run with `mode` unset,
i.e. `auto`. A real production relay with TLS was not run.)

**Accepting the invitation does not grant the role yet.** By default
(`membership.validation_mode: allowlist`) the invitee's account exists after they accept
(`invite list` shows `accepted`), but their membership in the project is `invited` and they
hold no project role: `keyorix rbac list-user-roles --user bob@example.com` shows only
`system_viewer`. A project admin advances the membership with the CLI:

```bash
keyorix project membership list payments --state invited
keyorix project membership advance payments --user bob@example.com --to activate --through
```

`list` prints the membership id, the user id, the state and the role. `advance` names the
membership by its id (`advance payments 7 --to verify`) or by `--user` (an email address or a
user id). By default it makes exactly one transition, so the three steps are `--to verify`,
then `--to provision`, then `--to activate`; with `--through`, `--to activate` also runs the
steps that are still missing, one request each, and prints each. Jumping straight to
`activate` without `--through` is refused with `cannot transition membership from invited to
active` (HTTP 409), and the error names the next valid action. The same steps are in the web UI
(**Members** tab, section "Pending onboarding": **Mark identity verified**, **Mark account
provisioned**, then **Activate — grants project role**). Both need the `roles.assign`
permission on the project, which a project admin has. The role from the invitation is granted
when the membership becomes `active`. `keyorix invite list` ends with a reminder of the
`membership list` command when it shows an `accepted` invitation. (Run natively against a SQLite
server in `allowlist` mode: `list`, one step at a time, `--through`, the 409 and an unknown user;
the email-link accept step was not run.)

The API lists carry the state and the address directly: `GET /api/v1/projects/<project-id>/memberships` rows have `membership_state` and `user_email` (the email only for a caller with `users.read` on the project), and `GET .../invitations` rows have `membership_state` and `invitee_email`.

With `membership.validation_mode: open` (a config-only change, then restart) the steps above
are not needed: accepting the invitation grants the role at once. Run: after `invite send` and
the invitee's `POST /auth/setup/consume`, `invite list` showed `accepted` and
`keyorix rbac list-user-roles --user bob@example.com` showed `system_viewer` and the invited
`project_developer`. There is no verification step between accept and access in this mode,
so use it only where the invitation link itself is enough proof of identity. To skip the steps for one person under `allowlist`, use the next route.

**First login of a new member.** After the invitee sets a password, or logs in with a
one-time password, secret reads are refused with `Finish account setup before continuing:
change your password and enrol a second factor (MFA), in either order.` until they have run
`keyorix change-password` and `keyorix mfa enroll` then `keyorix mfa activate` (MFA is required by
default, `security.require_mfa`); activating MFA ends the session, so they log in again with a
code. Tell them before they try their first read.

If you cannot set up delivery, create the account yourself, hand over a one-time password, and
assign the role (all three commands were run for this page):

```bash
keyorix user create --username carol --email carol@example.com --one-time-password
keyorix rbac assign-role --user carol@example.com --role project_developer --project payments
```

`user create` prints the one-time password once. Carol must change it at first login, and it
stops working after 72 hours.

### In the web UI

Open the project, then the **Members** tab. A project admin can pick an existing user and a
role under "Select a user to add", and **Invite by email** opens the same invitation as
`invite send`. The UI does the same as the commands above; the rule about email delivery
applies to it too. (Read from the web source, not driven in a browser for this page.)

## Add a CI identity

A CI job should not use a person's login. Give it its own identity in the project, a role, and
a token. (An AI assistant is not a CI job: it needs an identity of type `agent`, which gets no
secret values until an administrator grants them. See [howto-enable-mcp.md](howto-enable-mcp.md).)
Three commands, in this order:

```bash
keyorix machine create --project payments --name ci-deployer --type ci
keyorix machine grant-role ci-deployer --project payments --role project_viewer
keyorix machine token issue ci-deployer --project payments --name github-actions \
  --expires-in-days 90 --output-file ./ci.token
```

Real output of the three steps, from a test server:

```text
Machine identity created: id=1 name="ci-deployer" type=ci state=active
Granted role 'project_viewer' to machine identity 'ci-deployer'
Machine token issued and written to ./ci.token (mode 0600). It will not be shown again.

ID:      1
Prefix:  kx_machine_tTjTHV
Expires: 2027-04-01
```

The `ID` is the token id that `machine token revoke` takes (`machine token list` shows it too).
The token expires after 90 days unless you pass `--expires-in-days` (1 to 36500);
`--never-expires` issues one that does not.

Three things to know before you use it:

1. **A token with no role can do nothing.** If you skip `grant-role`, the token is valid but
   every call is refused. Reading a secret with such a token returned
   `Insufficient permissions (HTTP 403)`. Nothing at issue time warns you; run
   `keyorix machine roles ci-deployer --project payments` to see what it has.
2. **The token is shown once.** `--output-file` writes it to a new file with mode 0600 (and
   refuses to overwrite one), so it never appears in your terminal or shell history. Without
   `--output-file` it is printed once. If you lose it, issue a new one and revoke the old one.
3. **Give the least role.** Use `project_viewer` for a job that only reads secrets (a deploy
   that fetches configuration). Use `project_developer` only if the job writes or rotates
   secrets. Never give a CI job `project_admin`. With `project_viewer`, a test run could read a
   secret and was refused (HTTP 403) when it tried to create one.

Check that the token works the way you intended, from the machine that will use it:

```bash
export KEYORIX_SERVER=https://keyorix.example.com
export KEYORIX_TOKEN_FILE=./ci.token                  # the file you wrote above
keyorix secret get --ref payments/production/db-password --show-value
```

Add `KEYORIX_CA_FILE=<ca.pem>` if the server uses a certificate from a private CA. In CI,
store the token in the CI system's secret store and write it to a file for the job; do not put
it on a command line.

To take access away: `keyorix machine token list ci-deployer --project payments`, then
`keyorix machine token revoke ci-deployer <token-id> --project payments` (it asks `Revoke token
1? [y/N]` and aborts without a terminal; add `--force` in a script; the revoked token then
answers `Invalid or expired token (HTTP 401)`); or
`keyorix machine revoke-role ci-deployer --project payments --role project_viewer` to keep the
token but remove what it can do.

### In the web UI

The project's **Members** tab has a **Machine identities** section where an administrator can
create an identity, issue a token (shown once, with a Copy button), and suspend or revoke it.
**The web UI cannot grant the identity a role.** A token made only in the UI has no role until
you run `keyorix machine grant-role` (step 2 above). (Read from the web source: the section has
no role control; not driven in a browser for this page.)

## Share one secret with a colleague

A share is granted to a user ID, and both sides need a role in the secret's project first. Holding
the install's global `admin` role is not enough: on a fresh install the admin has no role in
project `1`, and `share create` is refused with:

```text
Error: failed to share secret: You own this secret but you are not a member of this secret's project, and only a project member can share it. Ask a project admin to give you a role in the project (for example project_admin), then share again. (HTTP 403) Next step: you do not have permission for this; ask a project admin, or request access with `keyorix request access`.
```

Give yourself and the recipient a role, find the recipient's ID, then share (`--permission read`
or `write`; add `--ttl 24h` for access that ends by itself):

```bash
keyorix rbac assign-role --user admin@keyorix.local --role project_admin --project payments
keyorix rbac assign-role --user alice@example.com --role project_viewer --project payments
keyorix user list                                  # the recipient's ID
keyorix share create --secret-id 1 --recipient-id 2 --permission read
keyorix share list --secret-id 1
```

The recipient then reads it with `keyorix secret get --ref payments/production/db-password
--show-value`. Revoking the share does not remove the recipient's project role, so a
`project_viewer` keeps read access to every secret in the project until you run
`keyorix rbac remove-role`. More: [SECRET_SHARING_USER_GUIDE.md](SECRET_SHARING_USER_GUIDE.md).

## Rotate, suspend and resume a secret

The day-to-day secret commands that the quick start does not show. All three take the secret's
id (`keyorix secret list` prints it) and were run for this page on a build from `main`
(a1489e221):

```bash
keyorix secret rotate --id 1                  # prompts for the new value (hidden)
printf 'new-value\n' | keyorix secret rotate --id 1   # no terminal: reads the new value from stdin
keyorix secret suspend --id 1                 # value reads are refused until resumed
keyorix secret resume --id 1
```

`rotate` writes a new version; the old versions stay in the history and the audit trail. While a
secret is suspended, every read of its value is refused with an error that names the next step
(`keyorix secret resume`); versions, shares and the audit trail are kept. `suspend
--clear-synced-copies` also empties the copies synced to Kubernetes; use it for a compromised
secret, and rotate afterwards. Who read a secret: `keyorix secret access-log --id 1`.

## If you are not an administrator

You can ask through the CLI. A person with no role in the project cannot resolve its name, so
give the project id: `keyorix request access --project-id 2 --role project_viewer --reason
"<why>"` (`--project payments` answers `project "payments" not found`). A project admin sees it
with `keyorix request list --project payments` and answers with `keyorix request review
--project payments --id 1 --action approve --ttl 8h`. Or send them the message below.

Ask your Keyorix project administrator, and tell them: "Please add me to project `<project>`
as `project_developer` (`keyorix rbac assign-role` or an invitation), and create a CI identity
`<name>` with `project_viewer` and send me its token through a secure channel (see
docs/howto-members-and-ci.md)."
