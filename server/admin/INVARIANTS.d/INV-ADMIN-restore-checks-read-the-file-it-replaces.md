- **INV-ADMIN-restore-checks-read-the-file-it-replaces** Every check `admin restore` makes on an
  existing SQLite target (populated target, rotation protocol, audit-trail rollback) reads the
  file literally at `storage.database.path`, read-only: they open it through
  `openExistingSQLiteReadOnly`, which percent-escapes the path in the `file:` URI. A path holding
  a `?` is refused before anything is opened, because the server's own open cuts a plain path
  there, so the checked file and the written file would differ. Why:
  docs/findings/2026-12-11-FINDING-restore-guards-skip-hash-db-path.md — with `#` the checks read
  an empty database and passed; with `?` restore wrote into the live one. Guard:
  `server/admin/restore_uri_metachar_path_test.go`. Not guarded: a new check that calls
  `sql.Open` itself, `admin backup` and `admin encryption rotate` on a `?` path.
<!-- section: Backup and restore -->
