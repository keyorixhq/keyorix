## SQLite `audit_durability: standard` now has a bounded loss window (`audit_sync_interval`)

Nothing to do. A SQLite server at `storage.database.audit_durability: standard` now runs a
background task that makes successful read-audit rows durable (an fsync of the `-wal` file) at most
every `storage.database.audit_sync_interval`, default `500ms` (ADR-112 Amendment 8, Decision 1).
Before, those rows stayed unsynced until the next write or checkpoint, with no time bound. The
start-up `INFO` line now names the interval instead of "no time bound on SQLite", and
`GET /api/v1/system/info` gains `security.audit_sync`. The section on audit durability still says
`standard` refuses to start on SQLite; that has not been true since Amendment 7, and SQLite
`standard` covers read audits only.

`audit_sync_interval` set on PostgreSQL or on SQLite `strict` refuses to start: remove it there.
SQLite `strict` (the default) and PostgreSQL are unchanged.
