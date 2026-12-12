# FINDING: `admin restore` pre-checks read the wrong SQLite file when the database path contains `#`

**Date:** 2026-12-11
**Component:** `server/admin` (`restore.go` — `openExistingSQLiteReadOnly`, `destinationEventsNewerThan`)
**Status:** Fixed (branch `fix/restore-guards-hash-db-path`)
**Regression test:** `TestAdminRestore_SQLite_URIMetacharPath_PopulatedTargetRefused`, `TestAdminRestore_SQLite_URIMetacharPath_BehindDestinationAuditTrailRefused`, `TestAdminRestore_SQLite_URIMetacharPath_NewerRotationProtocolRefused`, `TestAdminRestore_SQLite_QuestionMarkPath_LiveDatabaseUntouched` (`server/admin`)
**Severity:** Medium (restore safety checks fail open / needs an operator-chosen database path containing `#`)

## Summary

Both functions open the existing destination database as `"file:" + dbPath + "?mode=ro"` without
escaping `dbPath`. In a SQLite URI `#` starts a fragment, so for `/srv/data#1/secrets.db` SQLite
opens `/srv/data`, with the `?mode=ro` lost in the fragment: it creates an empty database there,
and the checks read "no tables" as "nothing to protect". With `--overwrite-existing`, restore then
(1) replaces a populated database without `--replace-existing-data`, and (2) restores an archive
older than the destination's own audit trail without `--allow-rollback`. The witness-file and
anchor-directory comparisons do not use this open and still apply, so (2) needs events newer than
the host's last witnessed checkpoint (the gap the destination comparison exists to close). The
rotation-protocol guard (`restore_rotation_protocol_guard.go`) uses the same helper and, by code
reading, is skipped the same way. The server itself opens such a path correctly.

## Reproduction

SQLite backend, database directory named `data#1`:

1. `admin backup` on any install with a checkpoint; `admin restore` it into `data#1` (empty).
2. Write one more audit event to that database (the host moves on after its last checkpoint).
3. Restore the same archive again with only the overwrite flag: accepted. In a directory without
   `#` it refuses with "the restore target database holds data".
4. From the state of step 2, `admin restore --overwrite-existing --replace-existing-data`:
   accepted. Without `#` it refuses with "… BEHIND this host's own last known state …, set by the
   destination database's own audit trail".

Replayed 3 times through `runAdminRestore`, same result each time. A directory named `data%41`
failed closed (restore errors, "unable to open database file" or a table lookup error). `?` was
not tried.

Reachability: `keyorix-server admin restore` → `runAdminRestoreV2` → `refusePopulatedRestoreTarget`,
`refuseNewerRotationProtocolAtRestoreTarget`, `readExistingDatabaseAuditEventCount`,
`destinationEventsNewerThan`, with `dbPath` taken from `storage.database.path`.

## Proposed fix

Open both through the escaping `internal/auditverify` already has for exactly this
(`sqliteURIPath` in `db.go`, e.g. via `OpenSQLiteReadOnlyInPlace`), or move that replacer to
`internal/sqlitepath` and use it in all three places. Regression test: the two refusals above with
the database in a directory containing `#`, `?` and `%41`. Once fixed, the host-directory
workaround in `server/admin/backup_roundtrip_rollback_oracle_test.go` can go.

## Addendum: fix, and what `?` did

The read-only open now percent-escapes the path (`sqliteReadOnlyURI`), and both functions go
through `openExistingSQLiteReadOnly`.

`?` was worse than `#` and escaping alone does not cover it. The server opens a plain
`storage.database.path` only up to the first `?`, while restore stats and renames the whole
string. On a deployment the server created that way, every restore check found no file, and the
"staged" database, opened through the server's own code, was the live one: `--overwrite-existing`
alone migrated and loaded into it, then failed with "the live database and key files were never
touched". `admin restore` now refuses a SQLite path holding a `?` before it takes the lock. Such
a restore could never complete before (the staged file never appears under its full name).
