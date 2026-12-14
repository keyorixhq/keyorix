### Fixed
- **A database path written as a SQLite URI or with a DSN suffix is no longer mistaken for a
  missing file.** With `storage.database.path` set to `file:/data/k.db?_pragma=...` (or
  `/data/k.db?...`), the server opened the right file but the upgrade-grace check stat the raw
  string, found nothing and reported a live database as a fresh install, so the upgrade grace
  window was skipped. `admin backup`'s free-space precheck did the same and silently skipped the
  check. Both now look at the file the server opens. The same fix covers the audit-witness
  location used by `verify-audit`, `accept-loss` and `repair-row` and by the server, the restore
  journal and anchor-directory checks, `admin init` (which created a stray file named after the
  suffix) and the startup permission and reachability checks, which now judge the real database.
  An empty path keeps meaning `./secrets.db`; an in-memory path is still treated as having no file.
  Guarded by `TestNoRawDatabasePathReachesAFileOperation`.
