## `rotate-kek --force` refused next to PostgreSQL replicas; retention purges use the database clock

**Breaking for scripts that pass `--force`.** On PostgreSQL, `keyorix-server admin encryption
rotate-kek --force` and `admin encryption migrate-provider --force` now exit 1 with
`--force cannot override it for a KEK change on PostgreSQL` when another server (a replica) or
admin command holds the database's lock; before, they warned and changed the KEK anyway, and the
replica still on the old key files made audit verification read BROKEN on every replica. With
nothing holding the lock, `--force` changes nothing. What to do: run KEK changes offline: stop
every server that uses the database (every replica, on every host), run the command without
`--force`, then start the replicas with the new key files (docs/operator/key-rotation-runbook.md,
section 2, and docs/operator/j6-key-rotation.md). SQLite is unchanged.

**Retention purges on PostgreSQL now measure their cutoff against the PostgreSQL server's clock**,
not the clock of the replica that runs them (audit-log purge, soft-delete purge, compliance-record
purge, per-secret purge dates). A replica whose clock runs ahead no longer deletes rows inside the
retention window. If the database clock cannot be read the purge fails and logs the error, and
runs again at the next interval; it does not fall back to the host clock. Keep the database
server's clock synchronised (NTP), since it now decides what is old enough to delete. SQLite keeps
the host clock. No configuration change is needed.
