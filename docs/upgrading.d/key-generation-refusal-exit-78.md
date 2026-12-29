## A start refused for an empty key directory over a used database exits 78, not 1

**What changes.** When `keyorix-server` finds no wrapped DEK at `storage.encryption.dek_path`
but the database already records a DEK epoch or already holds encrypted secret versions, it
refuses to generate a new DEK. That refusal exited with status 1; it now exits with status
**78** (operator action required), like the other key and secret-file refusals. The message is
unchanged: `no wrapped DEK at "<path>", but the database already records a DEK epoch ...` or
`... already holds encrypted secret versions: refusing to generate a new DEK`, with the
`keyorix-server: exit 78 (operator action required)` hint line last on stderr.

Restarting with the same empty key directory is refused the same way, so a retry cannot
help: the key files must be put back first. A database the check cannot read still exits 1
and is retried, as before.

**Who is affected.** Only automation that tests for status 1 on this refusal, and
supervisors that restart on any non-zero status. The shipped systemd unit
(`deploy/edge/keyorix-server.service`) sets `RestartPreventExitStatus=78`: the service now
stays `failed` after this refusal, where it used to restart into the same refusal every 30
seconds (`RestartSec=30`).

**What to do.**

- A health or supervisor script that treats exit 1 as "retry" and 78 as "stop and page an
  operator": nothing to change, this refusal now lands in the second group.
- A script that matches status 1 for this refusal specifically: match 78 as well (or any
  non-zero status).
- A unit file you wrote yourself, without `RestartPreventExitStatus=78`: add it, or the
  supervisor keeps restarting into the refusal.
- The fix for the refusal itself is unchanged: give the server the deployment's key set (the
  shared volume or the same mounted Secret, a copy from a running replica, or your key
  backup). Do not remove database rows or point `dek_path` at a new directory to make it
  start. See [startup-refusals.md](../operator/startup-refusals.md#no-wrapped-dek-but-the-database-already-holds-encrypted-data).
