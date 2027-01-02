### `storage.database.integrity_check_interval`

`storage.database.integrity_check_interval` (Go duration, default `168h`, i.e. weekly) is how often
a running server checks its SQLite file with `PRAGMA integrity_check`. `0` turns the check off;
a value below `1h` is refused at start. SQLite backend only; ignored for PostgreSQL.

```yaml
storage:
  database:
    integrity_check_interval: 168h
```

The first check runs one hour after start (or after one interval, if that is shorter), never
during start-up. The server does not read the file first to warm the cache (closing a second
handle on the database file inside the server process would drop the server's own SQLite file
locks); the log line says so. It checks one table at a time
(`integrity_check(<table>)`, which also compares every index with its table), each in its own
short read on a separate read-only connection, with a pause between tables. If the WAL grows by
more than 64 MB while one table is being read, the check stops, logs that it gave up and counts
as "gave up", not as a pass. Two checks never run at once, and shutdown stops a check that is
running.

What it does not cover: pages that belong to nothing (in no table and not on the freelist). Only
`keyorix-server admin validate` runs the whole-database check that finds those. No form of
`integrity_check` notices every changed byte, only structural damage.

A check that finds damage logs the table and SQLite's first lines, sets
`keyorix_sqlite_integrity_check_last_result{outcome="damaged"}` to 1 and fires the
`KeyorixSQLiteIntegrityCheckFailed` alert. The server keeps running, and secrets stored in
undamaged pages can still be read. Treat the alert as urgent: stop writing if you can, keep a
copy of the file, and restore from a backup (see `keyorix-server admin validate`).
