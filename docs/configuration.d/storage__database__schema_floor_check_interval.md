### Schema floor check interval (`storage.database.schema_floor_check_interval`)

`storage.database.schema_floor_check_interval` sets how often a running server
re-reads the schema compatibility floor (ADR-101, amendment 2026-12-26). When a
newer release has migrated the database and raised the floor above this binary's
schema epoch, the server logs an `ERROR` line naming both numbers. It then shuts
down: new requests are refused, requests in flight get the normal shutdown time,
and it exits 1. Its restart is refused until it runs the newer release. A failed
read only logs a `WARNING` and is retried; the server keeps running.

```yaml
storage:
  database:
    schema_floor_check_interval: 10s
```

A Go duration; default `10s`; allowed `1s` to `5m`. A value outside that range
or one that is not a duration refuses to start. Applies to PostgreSQL and SQLite
alike; each check is one primary-key read. Config file only. The start-up log
line `Schema compatibility floor: re-checked every …` states the effective value.
The check cannot be turned off: the maximum bounds how long an old replica can
keep serving after a newer one declared the schema unsafe for it.
