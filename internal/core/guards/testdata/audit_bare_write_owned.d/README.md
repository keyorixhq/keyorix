# audit bare-write exemptions owned elsewhere: one file per function

`TestAuditBareWriteGuard` (`internal/core/guards/audit_bare_write_guard_test.go`, #4718) fails on a
core-family `writeAuditEventFull` / `writeAuditEventDiff` call whose bool result is discarded, unless
the line above it carries `// audit-best-effort: <reason>`. A function in code that another session
owns, which may not be edited to add that marker, has a row here instead.

- One file per function, holding exactly one row: `file.go|func<TAB>reason`, with `func` as the
  guard prints it (`(*KeyorixCore).PurgeAuditLogs`).
- The file name is the key with `|` replaced by `__` and `(*`, `(` and `)` removed, plus `.tsv`:
  `audit_retention.go|(*KeyorixCore).PurgeAuditLogs` lives in
  `audit_retention.go__KeyorixCore.PurgeAuditLogs.tsv`. The loader rejects any other name.
- The reason starts with `OWNED:` and names the owner. A row whose function no longer discards a
  result fails: the owner deletes the file with the fix, or replaces it with a site marker.
- Files that do not end in `.tsv` (this README) are ignored.
