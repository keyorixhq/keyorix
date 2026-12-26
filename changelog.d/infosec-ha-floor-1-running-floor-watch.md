### Security

- A running server now re-reads the schema compatibility floor (ADR-101 amendment, 2026-12-26)
  every `storage.database.schema_floor_check_interval` (default `10s`, `1s` to `5m`). When a
  newer release has raised the floor above this binary's schema epoch, or the floor is corrupt,
  the server logs an `ERROR`, shuts down gracefully and exits 1, instead of serving until its next
  restart. A failed read logs a `WARNING` and is retried; it never stops the server. Applies to
  PostgreSQL and SQLite. The existing per-case database triggers stay as defence in depth. See the
  upgrade note "A running server stops when a newer release raises the schema floor".
