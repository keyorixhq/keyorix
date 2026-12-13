# Backup, restore and moving between backends with large databases

This page states what was verified for databases with millions of rows, which limits apply
and what a failure leaves behind. It gives no timings: those depend on the host and are in the
pull request that added the check (`scripts/migrate/scale-check.sh`).

## Directions that are verified

There is no separate migration tool. Moving between backends is `admin backup` on the source
and `admin restore` into a config that points at an **empty** database of the target backend
([SELF_HOSTING.md](../SELF_HOSTING.md#moving-from-sqlite-to-postgres)). Three combinations are
exercised with real binaries, each compared table by table (row count and checksum) against
the source and followed by `verify-audit`:

| From | To | Checked by |
|---|---|---|
| SQLite | SQLite | `scripts/migrate/scale-check.sh` |
| SQLite | PostgreSQL | `scripts/migrate/scale-check.sh`, `scripts/migrate/sqlite-to-pg-check.sh` |
| PostgreSQL | SQLite | `scripts/migrate/scale-check.sh`, `scripts/migrate/sqlite-to-pg-check.sh` |

PostgreSQL to PostgreSQL is not checked at scale. `sqlite-to-pg-check.sh` goes further for both directions: the audit chain verifies against a
checkpoint exported before the first move (no new genesis), the retention anchor is
byte-identical, and users, roles, shares, MFA, break-glass history, machine tokens and
dynamic-secret configs work on the other side. The container and Helm variants of this move are
pending a run on the e2e VM.

## Audit chain check before a backup

`admin backup` runs the `verify-audit` walk over the source database, with the checkpoint key
of the KEK it has just unlocked and `audit.offline_anchor_path` when set, before it writes the
archive. On a large database this walk reads every audit row once more, so it adds time to
every backup.

- Default: the verdict is printed (`verify-audit on the source database: ...`). A `BROKEN`
  chain is a `WARNING` on stderr and the backup is still taken (exit 0); that archive restores
  into a database whose chain is `BROKEN`.
- `--require-valid-chain`: the backup is refused (exit 1, no archive written) unless the verdict
  is `VALID`. `INDETERMINATE` (for example, a database no keyed server has checkpointed yet)
  is refused too.

On PostgreSQL the walk uses its own connection, not the backup's snapshot; a live server may
append events in between, which only lengthens the chain the archive holds.

## Memory

`admin backup`, `admin restore` and `admin verify-audit` read and write tables row by row (or in
fixed batches), so their peak memory does not depend on how many rows a table has. This is what
`scale-check.sh` measures at three sizes: peak resident memory at the largest size should be
within the noise of the smallest. With two or more sizes the script fails when a leg's peak at
the largest size is out of proportion to the smallest, and
`go test ./server/admin -run TestScale_` runs it as a Go test (it is opt-in and can also cover
both PostgreSQL directions; the switches are listed in the header of
`server/admin/backup_restore_scale_test.go`). If you see memory growing
with the database, that is a bug: report it with the command and the table sizes.

Disk is what grows. A restore unpacks the archive into a staging directory under `$TMPDIR`
before it loads anything, so `$TMPDIR` needs room for the archive's uncompressed contents (the
pre-flight check estimates four times the archive size and runs on that directory). Point
`TMPDIR` at a large filesystem for a large restore. On SQLite the restored database is also built
beside the live path (`<db>.restoring-<timestamp>`) before it is installed, so that filesystem
needs room for a second copy of the database.

## Limits

- **Per-table and total size of an archive.** `admin restore` refuses an archive in which one
  table's data is larger than `--max-entry-bytes` (default 1 GiB uncompressed) or whose total is
  larger than `--max-total-bytes` (default 2 GiB). They exist so that a crafted archive cannot
  fill the disk before its signature is checked. The audit log is normally the first table to
  reach the default. For an archive you made yourself, raise both:

  ```sh
  keyorix-server admin restore --input backup.tar.gz \
    --max-entry-bytes 17179869184 --max-total-bytes 34359738368
  ```

- **Backup consistency.** On SQLite a backup needs the server stopped; on PostgreSQL it reads
  through one snapshot and works beside a live server (see `admin backup --help`). A larger
  database keeps that lock or snapshot for longer.
- **One transaction.** A PostgreSQL restore loads everything in one transaction, so the database
  holds either none of the archive's rows or all of them.

## Large database: before you move one

The move between backends (SQLite to PostgreSQL, and PostgreSQL to SQLite) and a restore of a
large backup read the archive table by table and insert rows in batches of 200, so the memory
they use does not depend on how big a table is. Tested sizes: the in-process tests
(`go test ./server/admin -run 'TestMigrateScale_|TestRestoreScale_'`, PostgreSQL legs with
`KEYORIX_TEST_PG_DSN`) move a seeded instance in both directions and run each leg at two sizes,
up to 10,000 secrets with 3 versions each (30,000 versions), 200,000 audit events and the users,
roles, shares and access-log rows that go with them; the larger run may not use more memory
than the smaller one beyond a fixed allowance. On the target every table has the source's row
count, `verify-audit` accepts the chain, and every secret version decrypts with the key files the
restore installed. `scripts/migrate/scale-check.sh` repeats this with the real binaries at the
sizes in its header. Larger databases are not tested; the memory behaviour above is what to expect
from them, and growth with the table size is a bug to report.

Before you move one:

1. Stop the server (SQLite) and run `admin verify-audit` on the source. A chain that is broken
   before the move is still broken after it.
2. Check free space: `$TMPDIR` (about four times the archive), and for SQLite the target
   filesystem (a second copy of the database).
3. Raise `--max-entry-bytes` and `--max-total-bytes` if the archive is larger than the defaults
   (see Limits).
4. Create the target database empty. A restore into a populated database is refused unless you
   pass `--overwrite-existing`, and then the target's data is replaced.
5. After the restore, read its `verify-audit ... VALID` line and start the server on the target.

The container and Helm variants of this move are pending a run on the e2e VM.

## If a large restore or backup is killed

Verified on a large data set with SIGTERM and SIGKILL (`scripts/migrate/scale-kill-check.sh`):

| Killed during | Left behind | Way forward |
|---|---|---|
| `admin restore` into SQLite, while loading | staged files beside the live paths (`*.restoring-*`); no database at the live path, no installed key files, no journal; `verify-audit` on the target does not pass | run `admin restore` again: it removes the leftovers and loads from scratch |
| `admin restore` into PostgreSQL, inside the load transaction | the journal and staged key files; no installed key files; PostgreSQL rolls the transaction back, so the tables hold no archive rows | `admin restore --recover` (rolls back), then `admin restore --overwrite-existing` again: the restore had already created the empty schema, so a plain re-run is refused as a populated target. A plain re-run is also refused while the journal exists |
| `admin backup` | a partial archive file at `--output` | delete it and run the backup again: a backup never overwrites an existing file, and a restore from a partial archive is refused before it changes anything |

Details of every restore step are in [restore-failure-modes.md](restore-failure-modes.md).
