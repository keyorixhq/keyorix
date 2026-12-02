# PostgreSQL pilot proof

Session PG-PILOT-PROOF-DEC-1 (backlog R1.11), run 2026-12-02 on a Mac with native binaries built from
`main` at `e1248df7f`. PostgreSQL 16.16 on loopback, plain connection (`sslmode=disable`, so
`admin validate --posture` reports the one expected deviation). No containers. This page is the
PostgreSQL side only; the SQLite side is the runbook walks and drills in [docs/operator](../operator/),
the upgrade is [UPGRADING.md](../UPGRADING.md), the SQLite to PostgreSQL move is
[sqlite-to-postgres-proof.md](sqlite-to-postgres-proof.md).

Every step below was run with the real `keyorix-server` and `keyorix` binaries against a throw-away
database. Install paths, the database role and the database host are replaced by placeholders;
passwords, recovery keys, one-time passwords and TOTP secrets were generated for the run and are never
printed. The walk used `scripts/drills/lib.sh` for seeding and the documented commands for everything
under test. Exit codes are the commands' own.

## Verdict

See "Verdict" at the end of the page (filled in after items 1 to 4).

## 1. Fresh install on PostgreSQL

The steps are those of [postgres-single-binary.md](postgres-single-binary.md), run in an empty
directory with the database password in a `0600` file (`KEYORIX_DB_PASSWORD_FILE`) and the master
passphrase from `generate-secrets` (`KEYORIX_MASTER_PASSWORD_FILE`).

| # | Command | Expected | Actual | Result |
|---|---|---|---|---|
| 1.1 | `keyorix-server admin generate-secrets` | three `0600` files, values never printed | `created .../secrets/master_password (0600)`, `bootstrap_token`, `admin_password`; exit 0 | PASS |
| 1.2 | `keyorix-server admin init --storage-type postgres --config ./keyorix.yaml` | config + TLS cert + metrics token, no SQLite file | `Config written with storage.type: postgres and no SQLite file.`, no `keyorix.db`; exit 0 | PASS |
| 1.3 | set `storage.database.dsn` (`host=<db host> port=<port> user=<role> dbname=<db> sslmode=disable`), write `secrets/db_password`, then `admin init --config ./keyorix.yaml` | connects, creates nothing in the database | `Database: storage.type is "postgres", no local database file to create`; `database TLS: the dsn's sslmode=disable -- connection is NOT encrypted`; exit 0 | PASS |
| 1.4 | `keyorix-server admin encryption init --config ./keyorix.yaml` | DEK generated and wrapped | `Generated and wrapped new DEK`, `Key version: v1`; exit 0 | PASS |
| 1.5 | `keyorix-server admin migrate --config ./keyorix.yaml` | schema created | `database migrated successfully`; exit 0 | PASS |
| 1.6 | `keyorix-server admin validate --posture --config ./keyorix.yaml` | page says "No deviations found" | `1 deviation(s) ... storage.database.insecure_disable_database_tls`, exit 1. This is the `sslmode=disable` of the test database, which the page's own error table names; with `sslmode=require` or `verify-full` it is the clean result (pending e2e VM) | PASS (expected deviation) |
| 1.7 | `keyorix-server admin recovery-key rotate --config ./keyorix.yaml` | key shown once | `Recovery key generated (generation 1).` plus the banner; exit 0 | PASS |
| 1.8 | start `keyorix-server`, `curl --cacert certs/server.crt https://127.0.0.1:<port>/health` | healthy | `{"auth_rate_limit":"ok","status":"healthy",...}` | PASS |

Journeys on the running server (the CLI as an operator would use it):

| # | Command | Result |
|---|---|---|
| 1.9 | `keyorix system init` (first admin, bootstrap token), `keyorix login` | PASS |
| 1.10 | `keyorix mfa enroll`, `keyorix mfa activate` (TOTP), then login with password and code | PASS |
| 1.11 | `keyorix project create` x2, `keyorix secret create` x3, `keyorix secret update` x2 (three versions of secret 1) | PASS |
| 1.12 | `keyorix user create --one-time-password` (second user), `keyorix rbac assign-role` x2, `keyorix share create --secret-id 1 --recipient-id 2 --permission read` | PASS |
| 1.13 | `keyorix machine create`, `machine token issue`, `machine grant-role`; the token reads secret 1 over the API | PASS |
| 1.14 | `keyorix project list`, `secret list`, `user list`, `share list --secret-id 1` list what was created (3 projects incl. `default`, 3 secrets, 2 users, 1 share); every secret decrypts to the value that was written | PASS |

Audit chain, online and offline:

```
$ keyorix audit verify
Audit chain: VALID
  chained events:   34
  head id:          34
  checkpoint:       checked against a signed in-DB checkpoint (on-box truncation detection)
[exit 0]
$ keyorix audit verify --full
Audit chain: VALID                      [exit 0]
$ keyorix-server admin verify-audit --config ./keyorix.yaml        # server stopped
Verdict: VALID
  range:            id 1..41
  chained events:   41
[exit 0]
$ keyorix-server admin verify-audit --anchor ./checkpoint-export.json --checkpoint-key-file ./checkpoint.key
Verdict: VALID   (anchor authenticated)                            [exit 0]
```

(Event counts are from one run; they differ on every install.)

Item 1: **PASS**. 1.6 is a PASS only because the test database has no TLS; the verify-full variant is
listed under "Pending e2e VM".

## 2. Backup and restore drill

Same instance as item 1 (server stopped for the anchor, key and verdicts). The database is wiped by
`DROP SCHEMA public CASCADE; CREATE SCHEMA public;` behind the server's back, the step
[upgrade-rollback.md](../operator/upgrade-rollback.md) 4B names.

| # | Command | Expected | Actual | Result |
|---|---|---|---|---|
| 2.1 | `keyorix-server admin audit export-checkpoint` and `export-checkpoint-key` (off-host anchor) | files written | exit 0 each | PASS |
| 2.2 | `keyorix-server admin backup --output ./backup.tar.gz --config ./keyorix.yaml` | archive | `Backup written to ./backup.tar.gz (80 table(s), 224 row(s) total, 2 key file(s))`; exit 0 | PASS |
| 2.3 | the same command again, same path | refuses to overwrite | exit 1 | PASS |
| 2.4 | `verify-audit` at backup time | VALID | `chained events: 44` (includes the backup's own `admin.backup_created`) | PASS |
| 2.5 | wipe the database | empty | `verify-audit` now says `relation "audit_events" does not exist`, exit 3 | PASS |
| 2.6 | `admin restore --input ./backup.tar.gz` on the same host (key files still there) | refused | `Error: key file "keys/kek.salt" already exists and is not empty -- restore refuses to overwrite it (pass --overwrite-existing ...)`; exit 1 | PASS |
| 2.7 | `admin restore --input ./backup.tar.gz --overwrite-existing` | restores, verifies | `Restored 80 table(s), 224 row(s), 2 key file(s)`, `verify-audit on the restored database: VALID`; exit 0 | PASS |
| 2.8 | `admin restore --input ./backup.tar.gz` again (database now has data) | refused | `Error: target Postgres database already has 80 table(s) -- restore refuses to overwrite it (pass --overwrite-existing ...)`; exit 1 | PASS |
| 2.9 | `admin restore ... --overwrite-existing` again | refused, nothing changed | `Error: the restore target database holds data (tables with rows: ...) ... pass --replace-existing-data as well`; exit 1 | PASS |
| 2.10 | `verify-audit` on the restored database | VALID, 44 events | `chained events: 44` | PASS |
| 2.11 | `verify-audit --anchor ./checkpoint-export.json --checkpoint-key-file ./checkpoint.key` | VALID, anchor authenticated | exit 0 | PASS |
| 2.12 | start the server on the restored database; admin login with password and TOTP; all three secrets decrypt to the written values (secret 1 at its latest version, three versions); share intact; machine token reads secret 1 | all work | all work | PASS |
| 2.13 | `keyorix secret create` after the restore, then `keyorix audit verify --full` and `admin verify-audit` | new events chain onto the restored head | `chained events: 44 -> 54`, VALID online and offline | PASS |

A restore onto a replacement host (no key files, a second empty database), a one-byte-flipped archive
and a stale backup over a newer database are the legs of `scripts/drills/backup-restore.sh`, which
passed on PostgreSQL in the same session (see "Existing drills" below).

Item 2: **PASS**. Note for operators: after a database loss on the **same** host the plain command of
[SELF_HOSTING.md](../SELF_HOSTING.md#5-backup-and-restore) is refused because the key files exist
(step 2.6); `--overwrite-existing` moves them aside (`*.pre-restore-<timestamp>`) and is the documented
flag for that case. On a replacement host no flag is needed.

## 3. Key rotation on PostgreSQL

Walked as [key-rotation-runbook.md](../operator/key-rotation-runbook.md) sections 2 to 6 say, on a
seeded instance (3 secrets, one with 3 versions, a share, a machine token, a TOTP admin). "Read all
secrets" is `keyorix secret get --id N --show-value` for each of the three, compared as text.

| # | Command (runbook step) | Expected | Actual | Result |
|---|---|---|---|---|
| 3.1 | read the 3 secrets | values A | read | PASS |
| 3.2 | `admin backup --output ./pre-rotation.tar.gz` beside the **live** server (2.1) | PostgreSQL: works | `Backup written ... (80 table(s)...)`; exit 0 | PASS |
| 3.3 | `admin encryption rotate --confirm` beside the live server (2.4) | refused | `Error: a Keyorix server (or another admin command) appears to be using this database ...`; exit 1 | PASS |
| 3.4 | the same with `--force` (2.4) | refused on PostgreSQL | `... --force cannot override it for a DEK rotation on PostgreSQL ...`; exit 1 | PASS |
| 3.5 | `keyorix audit checkpoint`, stop, `admin encryption status`, `validate`, `verify-audit`, `audit export-checkpoint`, `audit export-checkpoint-key` (2.2, 2.3, 5) | healthy, anchor and old key written | exit 0 each | PASS |
| 3.6 | `admin encryption rotate --dry-run`, then `--confirm` (3) | rotated | `Dry run complete`; rotation exit 0 | PASS |
| 3.7 | `encryption validate`, `rotate --dry-run` again (4) | every row opens | exit 0 | PASS |
| 3.8 | start, login, read the 3 secrets, `audit verify --full` (4) | values A, VALID | identical to 3.1; VALID | PASS |
| 3.9 | `admin backup --output ./post-dek.tar.gz` | archive | exit 0 | PASS |
| 3.10 | `admin encryption rotate-kek --confirm --passphrase-file ./old_master_password --new-passphrase-file ./new_master_password` (3) | re-wrapped, audit state carried | `Rotating KEK -- re-wrapping DEK under new passphrase...`, key transition completed; exit 0 | PASS |
| 3.11 | new passphrase in place; `validate`, `verify-audit`, start, read the 3 secrets, `audit verify --full` | values A, VALID | identical to 3.1; VALID | PASS |
| 3.12 | `verify-audit --checkpoint-key-file <new> --previous-checkpoint-key-file <old> --anchor <pre-rotation anchor>` (5) | VALID, old anchor authenticated | `Key transitions: 1 recorded ... old-key signatures checked: 1`; exit 0 | PASS |
| 3.13 | `admin backup --output ./post-kek.tar.gz` | archive | exit 0 | PASS |
| 3.14 | restore the **pre-rotation** archive, old passphrase back in place, `--overwrite-existing --replace-existing-data` (6) | refused as behind | `Error: refusing to restore: this backup's audit trail (36 event(s)) is 30 event(s) BEHIND this host's own last known state (69 event(s)) ...`; exit 1 | PASS |
| 3.15 | the same with `--allow-rollback` | restored | `verify-audit on the restored database: VALID`; exit 0 | PASS |
| 3.16 | `rotate --dry-run`, start, read the 3 secrets, `audit logs --event-type admin.restore_rollback_override`, `audit verify --full`, offline `verify-audit` | values A, override audited, VALID | identical to 3.1; `admin.restore_rollback_override ... 30 audit event(s) behind`; VALID | PASS |

### The #4923 case (`secret_versions.cache_epoch`)

A PostgreSQL to PostgreSQL restore of the archive taken after the DEK rotation (3.9), into a second
empty database on a replacement host, compared with `migratecheck table-sums` (source sums taken before
the backup, restored side limited to the same audit id):

```
$ migratecheck table-sums   (source vs restore, 80 tables)
secret_versions: source 5 rows, restored 5 rows        <- checksum differs, row count equal
secret_versions.cache_epoch  source: 5 rows = 1        restored: 5 rows = 0
every other column of every secret_versions row, ciphertext included, is identical (cmp of the rows without cache_epoch)
```

So #4923 reproduces on main: the restore leaves `cache_epoch` at 0 where the DEK rotation sweep had
raised it to 1. **#4940 is still open and unmerged** (checked 2026-12-02), so main's `migratecheck`
reports this table. A `migratecheck` built with the one-line change of #4940
(`secret_versions.cache_epoch` added to `deliberateColumns`) on the same two databases says
`all 80 tables equal`: with #4940 the comparison is clean, without it a PG to PG restore after a DEK
rotation reads as a difference in exactly that column. No data differs. `cache_epoch` was not
compared for the pre-rotation archive restored in place (3.14 to 3.16); the check there is that every
value reads back and the chain verifies.

### Compared with SQLite (key-rotation-runbook.md) and what is PostgreSQL only

- Same: the pre-rotation archive is refused as BEHIND and restores with `--allow-rollback`, the override
  is audited, every value reads back, the chain is VALID (the runbook's rehearsal is SQLite).
- PostgreSQL only: `admin backup` works beside a live server (SQLite refuses, 3.2); `--force` cannot
  override a live server for a DEK rotation (3.4, the runbook shows this too); `--replace-existing-data`
  deletes the rows inside the load transaction (nothing is moved aside but the key files);
  `secret_versions.cache_epoch` differs after a restore of a rotated instance (#4923, above).
- From the existing `kek-archive.sh` drill (passed, below): on PostgreSQL a second restore in place of
  the post-rotation archive also needs `--allow-rollback`, because ids rather than rows are compared.
- The runbook's section 8 says the PostgreSQL-only rows are covered by tests, not a drill. The `--force`
  refusal is now run on PostgreSQL (3.4); the epoch fence and the older-admin-binary refusal are not.

Item 3: **PASS**.
