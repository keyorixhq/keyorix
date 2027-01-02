## A SQLite server checks its file weekly

A server on SQLite now runs SQLite's `PRAGMA integrity_check` on its own database once a week
(`storage.database.integrity_check_interval`, default `168h`), starting one hour after it starts.
Before, nothing checked the file while the server ran, and a damaged page was found only by the
request that read it.

What changes for you:

- Once a week the server checks the file one table at a time with pauses in between. It does not
  read the whole file first (that would drop SQLite's file locks held by the server process), so
  the check reads each table through SQLite. Disk reads go up for that time; requests are not
  blocked.
- New log lines start with `SQLite integrity check:`. A finding is an `ERROR:` line naming the
  table; the server keeps running.
- New authenticated metrics `keyorix_sqlite_integrity_check_last_result`,
  `keyorix_sqlite_integrity_check_last_run_timestamp_seconds` and
  `keyorix_sqlite_integrity_check_duration_seconds`, and new alerts
  `KeyorixSQLiteIntegrityCheckFailed` (critical) and `KeyorixSQLiteIntegrityCheckIncomplete`
  (warning) in `deploy/observability/prometheus-alerts.yaml`. Load the new rules if you keep your
  own copy.
- To turn it off, set `storage.database.integrity_check_interval: 0`. A value below `1h` now
  refuses to start.
- PostgreSQL servers are not affected.
