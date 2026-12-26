## A hung SQLite `-wal` fsync fails audit closed to strict

Nothing to do unless you alert on audit sync. This applies to a SQLite server at
`storage.database.audit_durability: standard`. If one fsync of the `-wal` file by the
`audit_sync_interval` task has not returned within three intervals (1.5s at the default `500ms`),
the server now:

- logs one `ERROR` that names the disk;
- counts the stall in the new counter `keyorix_audit_wal_sync_stalls_total` and in
  `keyorix_audit_wal_sync_failures_total`;
- moves audit durability to strict until restart, as three failed syncs in a row already did.

Every later audit commit then waits for its own disk sync. Before this change a disk that hung
instead of returning an error counted nothing and never failed closed, and
`GET /api/v1/system/info` and shutdown waited for the disk.

`security.audit_sync` in `GET /api/v1/system/info` gains `stalls_total` and, while a stalled fsync
has not returned, `stalled_since`. It answers while the fsync hangs. If the stalled fsync returns
later, a success is counted (`syncs_total`) and the rows it covered are durable, but audit stays
strict until restart. Shutdown no longer waits for a stalled fsync: it returns an error saying that
read-audit rows committed since the last sync may not be durable, and the process exits.

With a very short `audit_sync_interval` (for example `10ms`, deadline `30ms`), a slow disk can fail
closed even though it never truly hangs. That direction is safe (strict audit, slower reads). Keep
the interval at a few hundred milliseconds or more if your disk's fsync latency is not well below
three intervals. The section on audit failure behaviour in `docs/security/hardening-guide.md`
does not mention stalls yet.

SQLite `strict` (the default) and PostgreSQL are unchanged.
