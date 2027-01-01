## SQLite commits with fdatasync by default

What changes: on SQLite, `storage.database.fdatasync` now defaults to `true`, so on Linux, FreeBSD,
illumos and NetBSD each commit syncs with `fdatasync(2)` instead of `fsync(2)`. `synchronous=FULL`
stays and no durability promise changes. PostgreSQL is not affected; macOS and Windows keep `fsync`.

What to do:

- Nothing, in most deployments. Writes get faster (on ext4 about a third).
- To keep `fsync`, set `storage.database.fdatasync: false` before upgrading. An explicit `false`
  is honoured by the server and by every `keyorix-server admin` command.
- If the server runs under a seccomp profile of your own, allow `fdatasync` wherever `fsync` is
  allowed. A profile that refuses it with an error is detected at start-up: the server keeps `fsync`
  and logs "fdatasync(2) on a probe file failed". A profile that KILLS the process on `fdatasync`
  now kills it at start-up; allow the call, or set the key to `false`. The shipped Helm chart and
  systemd units need no change.
- If `storage.database.fdatasync: true` was set on macOS or Windows, the start-up warning that the
  platform cannot switch stays; without the key it is no longer logged.

Details and the power-cut evidence: "Committing with fdatasync" in [CONFIGURATION.md](../CONFIGURATION.md).
