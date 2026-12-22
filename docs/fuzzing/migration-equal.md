# Migration equivalence oracle (KMIGR-1)

A database migrated from an earlier release must be equivalent to a freshly
created one, and data written before the migration must survive it. This page
records what is checked, by which test, and what is not.

## How versions and migrations work here

- There is no numbered migration list and no per-step version table. The boot
  path (`migrateSQLite` / the PostgreSQL equivalent, called through
  `withMigrationLock` in `internal/storage`) runs GORM `AutoMigrate` plus the
  hand-written `migrate_*.go` steps, every time, idempotently. A "version" is
  therefore a release whose database file exists, not a counter.
- A schema epoch (`factory_schema_epoch.go`) is a floor/refusal marker: a
  database older than the supported range is refused, a newer one is refused.
  It is not a step index and cannot be used to stop "at version v".
- Historic versions are reproduced from snapshots written by that release's own
  code: `internal/storage/testdata/upgrade-snapshots/<tag>` (SQLite) and
  `upgrade-snapshots-pg` (PostgreSQL). Sources: v0.91.0, v0.92.1, v0.93.0,
  v0.94.0, v0.95.3, v0.96.3. See the README there.
- Versions that cannot be built: anything older than v0.91.0 (refused by the
  epoch floor, see `factory_schema_epoch_v096_refusal_test.go` and
  `factory_schema_epoch_pre3258_refusal_test.go`), and intermediate patch
  releases with no snapshot (running "the migrations up to v" on an empty
  database is not possible because the migrations are not individually
  addressable; a snapshot is the only faithful way to get an old schema).

## What "equivalent" means

| Aspect | Compared | Where |
|---|---|---|
| tables, columns, type, NOT NULL, default, PK position | yes (BIGINT/INTEGER and BOOLEAN/NUMERIC folded) | `ugSchemaOf` |
| explicitly created indexes: name, uniqueness, partial flag, columns | yes | `ugSchemaOf` |
| triggers, views, partial-index definition (WHERE text) | yes, whitespace-normalised SQL | `ugTriggerViewLines` |
| constraints beyond NOT NULL/PK/UNIQUE index | no (SQLite keeps FK/CHECK only inside table SQL; column order not compared either) | - |
| automatic indexes behind PRIMARY KEY / UNIQUE | no | - |
| row data of seeded fixtures | yes: secrets decrypt, `Authorize` verdicts equal, audit rows kept and chain verifies, whole-database dump equal across a second migration | oracles 1-4 |

Documented exceptions: `ugExpectedSchemaDiffs` (columns an upgrade retains on
purpose). An exception that stops occurring is itself a failure.

## Oracles

| Id | Statement | Test | Does NOT verify |
|---|---|---|---|
| A (6) | schema(head via v) equals schema(fresh head) | `FuzzUpgradeFromOldSchema`, `ugCheckFreshSchema` | column order; table-level CHECK/FK text; PostgreSQL (PG targets have their own) |
| B (1-3) | data seeded at v is readable and unchanged after migration | same, seeds from the snapshot plus generated state | machine identities, MFA, SSO state; intended refusals |
| C (4) | second migration changes no schema and no row | same | WAL checkpoints (invisible by construction) |
| C (5) | upgrade stopped after any write statement and restarted equals an uninterrupted one | `FuzzUpgradeInterrupted` | a torn write inside SQLite; it models fail-stop at statement boundaries |

SQLite transaction behaviour: the boot migration runs inside one
`BEGIN EXCLUSIVE` transaction taken by `withMigrationLock`, so an interruption
rolls everything back and the restart sees the old database. The "bare" mode
(no lock, autocommit) is exercised only as a red proof of what the lock buys
(`TestUpgradeInterrupted_V091_BarePathArtefact`).

## Fuzz targets and red proofs

`FuzzUpgradeFromOldSchema` and `FuzzUpgradeInterrupted` take the start version,
generated state and the interruption point from the input bytes.
`TestUpgradeOracles_RedProof` plants defects and requires the named oracle to
fire: `invariant6_upgrade_missing_an_index` (a migration that forgets an
index), `invariant6_upgrade_changed_a_column_type`,
`invariant6_expected_difference_disappears`, and, added with the trigger/view
comparison, `invariant6_upgrade_missing_a_trigger`.

## Introspection helper

`ugSchemaOf(*sql.DB)` is the canonical SQLite description (`sqlite_master` and
`pragma_table_info` / `pragma_index_list`); `ugSchemaDiff` is the differ. A
PostgreSQL description and differ live in `upgrade_pg_state_test.go` and run
only when `KEYORIX_TEST_PG_DSN` is set (skipped otherwise; not run in this
session).
