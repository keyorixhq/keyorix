## A running server stops when a newer release raises the schema floor

From this release on, a running server re-reads the schema compatibility floor
every `storage.database.schema_floor_check_interval` (default `10s`). Suppose one
replica runs a release that raises the floor above this release's schema epoch
(the release notes say so) and migrates the shared database. Each replica still on
this release then logs `ERROR: ... minimum compatible schema epoch of N ... above
this binary's schema epoch M ...`, finishes its in-flight requests and exits with
status 1. Your supervisor's restart of the old binary is refused, as before. Roll
the remaining replicas onto the new release.

Nothing changes for an upgrade that does not raise the floor: a newer
`schema_epoch` alone does not stop an older replica. A database that cannot be
read (an outage, a failover) never stops the server through this check. It logs
`WARNING: could not re-read the schema compatibility floor (...)` with a count,
and logs a recovery line once reads work again.

The check narrows the window after a floor raise; it does not close it. An old
replica can still write for up to one interval plus its shutdown time. Where the
release notes ask you to stop every server before upgrading (scale to zero), keep
doing that. On SQLite the check covers `admin migrate --force` by a newer binary
against the database of a running server. Details:
[storage.database.schema_floor_check_interval](../configuration.d/storage__database__schema_floor_check_interval.md).
