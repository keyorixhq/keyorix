## A password containing a NUL character is refused

The password policy now refuses any new password that contains a NUL (null, `\x00`)
character, on every path that sets one: the first-admin `/system/init`, setup-link
consume (`/auth/setup/consume`), user create, change-password and the admin
password checks. This rule is not configurable and applies whatever `password_policy`
you set.

Why: the request-body filter rejects any JSON body that contains a NUL with a 400.
A password set with one (possible through setup and init, which did not refuse it)
could never be sent back as the current password for change-password or a
re-authentication, so the account could not change its password or pass those checks.

**Action for existing installs:** none unless a user already has such a password.
That user still signs in only if their client can send the NUL; if they are locked
out of change-password or re-authentication, an administrator issues them a new
server-generated one-time password with `keyorix user reissue-one-time-password <user>`.
They sign in with it and must change their password at that login, and the new
password goes through the refusing policy. An administrator stuck on their own
account uses `keyorix-server admin recover-admin`. No data migration is needed or
performed.
