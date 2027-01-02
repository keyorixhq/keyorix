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

**PG PILOT PROOF: PASS (items 1-4)** on PostgreSQL 16.16, native binaries, loopback, `sslmode=disable`.
What this does not cover is listed under "Still pending". Details: items 1 to 4 below; the drills
that back them are under "Existing drills".

**Second pass (section 5, PG-MULTIREPLICA-PROOF-DEC-1, 2026-12-02).** Two replicas on one database:
**PASS**, with one finding ([#4992](https://github.com/keyorixhq/keyorix/issues/4992): a replica that
missed `rotate-kek` was not refused and left `audit verify` BROKEN; fixed by #5040, and since
KEK-ROTATE-FENCE-DEC-1 the walk asserts the refusal, see MR-5). An older binary against the migrated
database: **PASS** (the v0.96.3 server and `migrate` refuse and write nothing; the older `encryption rotate
--confirm` is the documented exception). Lost admin with an SSO-created account: **PASS** (the account is
seeded in the SSO shape, there is no IdP). Accept-loss step 6 on PostgreSQL: **runs** (it first ended in `SKIP postgres` because
PostgreSQL installs have no host witness file; since PG-WITNESS-READERS-1 its leg reads an anchor directory, see 5.5). Interactive prompts under a
terminal: not run in the sandbox (no pty); run on the e2e VM in section 6.3.

**Container pass (section 6, PG-CONTAINER-DRILL-1, 2026-12-09, e2e VM).** Compose install on PostgreSQL 15 and 16 with
`verify-full`, MFA and a pty prompt walk, `admin validate --posture`: `No deviations found.`; backup, upgrade
v0.97.0 to `main`, rollback and restore: **PASS**, except that the documented restore into **wiped volumes
failed** then ([#5356](https://github.com/keyorixhq/keyorix/issues/5356)); the fix is on `main` and the same restore
was re-run in containers on 2026-12-22 (PG-CONTAINER-DRILL-3, section 6.1a): **PASS** on PostgreSQL 15 and 16. The
v0.97.0 CLI echoes the TOTP code at `mfa activate` and `mfa stepup` (hidden on `main`, seen on a pty in 6.3a), and `rotate-kek` showed no
prompt on the v0.97.0 image. The recovery key is in no Docker log. Helm/kind: J1 to J6 pass nightly on
GitHub, and two server replicas were run on a kind cluster on the VM (6.5): install, cross-replica write and
read, rolling restart, kill of one replica during writes, `helm upgrade` under writes and the audit chain (VALID through the API) pass;
the DEK rotation with the replicas stopped **passes** on Kubernetes since 2026-12-30, run in a maintenance pod inside the
cluster, with `admin verify-audit` VALID (6.5).

## 1. Fresh install on PostgreSQL

The steps are those of [postgres-single-binary.md](postgres-single-binary.md), run in an empty
directory with the database password in a `0600` file (`KEYORIX_DB_PASSWORD_FILE`) and the master
passphrase from `generate-secrets` (`KEYORIX_MASTER_PASSWORD_FILE`).

| # | Command | Expected | Actual | Result |
|---|---|---|---|---|
| 1.1 | `keyorix-server admin generate-secrets` | three `0600` files, values never printed | `created .../secrets/master_password (0600)`, `bootstrap_token`, `admin_password`; exit 0 | PASS |
| 1.2 | `keyorix-server admin init --storage-type postgres --config ./keyorix.yaml` | config + TLS cert + metrics token, no SQLite file | `Config written with storage.type: postgres and no SQLite file.`, no `keyorix.db`; exit 0 | PASS |
| 1.3 | set `storage.database.dsn` (`host=<db host> port=<port> user=<role> dbname=<db> sslmode=disable`), write `secrets/db_password`, then `admin init --config ./keyorix.yaml` | connects, creates nothing in the database (the schema is built by 1.4) | `Database: storage.type is "postgres", no local database file to create`; `database TLS: the dsn's sslmode=disable -- connection is NOT encrypted`; exit 0 | PASS |
| 1.4 | `keyorix-server admin encryption init --config ./keyorix.yaml` | DEK generated and wrapped; on PostgreSQL it also opens the database and builds the schema, so it prints the `audit index build: creating ... CONCURRENTLY` lines | `Generated and wrapped new DEK`, `Key version: v1`; exit 0 | PASS |
| 1.5 | `keyorix-server admin migrate --config ./keyorix.yaml` | schema created | `database migrated successfully`; exit 0 | PASS |
| 1.6 | `keyorix-server admin validate --posture --config ./keyorix.yaml` | page says "No deviations found" | `1 deviation(s) ... storage.database.insecure_disable_database_tls`, exit 1. This is the `sslmode=disable` of the test database, which the page's own error table names; with `sslmode=require` or `verify-full` it is the clean result (6.1.4 on the e2e VM) | PASS (expected deviation) |
| 1.7 | `keyorix-server admin recovery-key rotate --config ./keyorix.yaml` (on a terminal; without one it refuses, because the key would land in a log or a pipe: add `--recovery-key-file <path>`) | key shown once | `Recovery key generated (generation 1).` plus the banner; exit 0 | PASS |
| 1.8 | start `keyorix-server`, `curl --cacert certs/server.crt https://127.0.0.1:<port>/health` | healthy | `{"auth_rate_limit":"ok","status":"healthy",...}` | PASS |

Journeys on the running server (the CLI as an operator would use it):

| # | Command | Result |
|---|---|---|
| 1.9 | `keyorix system init` (first admin, bootstrap token), `keyorix login` | PASS |
| 1.10 | `keyorix mfa enroll`, `keyorix mfa activate` (TOTP), then login with password and code | PASS |
| 1.11 | `keyorix project create` x2, `keyorix secret create` x3, `keyorix secret update` x2 (three versions of secret 1) | PASS |
| 1.12 | `keyorix user create --one-time-password` (second user), `keyorix rbac assign-role` x2 (`--role project_admin` for the admin and `--role project_viewer` for the second user, both `--project default`: a share needs its owner to be a member of the secret's project, else HTTP 403), `keyorix share create --secret-id 1 --recipient-id 2 --permission read` | PASS |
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
listed under "Still pending".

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
| 2.7 | `admin restore --input ./backup.tar.gz --overwrite-existing` (the database was wiped in 2.5) | restores into the empty database, verifies | `Restored 80 table(s), 224 row(s), 2 key file(s)`, `verify-audit on the restored database: VALID`; exit 0 | PASS |
| 2.8 | `admin restore --input ./backup.tar.gz` again (database now has data) | refused | `Error: target Postgres database already has 80 table(s) -- restore refuses to overwrite it (pass --overwrite-existing ...)`; exit 1 | PASS |
| 2.9 | `admin restore ... --overwrite-existing` again | refused, nothing changed | `Error: the restore target database holds data (tables with rows: ...) ... pass --replace-existing-data as well`; exit 1 | PASS |
| 2.10 | `verify-audit` on the restored database | VALID, 44 events | `chained events: 44` | PASS |
| 2.11 | `verify-audit --anchor ./checkpoint-export.json --checkpoint-key-file ./checkpoint.key` | VALID, anchor authenticated | exit 0 | PASS |
| 2.12 | start the server on the restored database; admin login with password and TOTP; all three secrets decrypt to the written values (secret 1 at its latest version, three versions); share intact; machine token reads secret 1 | all work | all work, except the machine token: since the restore ends the credentials it carried (sessions, tokens, machine credentials, MFA recovery codes; `--keep-credentials` keeps them) the token is refused with HTTP 401 and a new one is issued with `machine token issue`. Re-walked 2026-12-29 on `main` `9115f8a0a` ([re-walk](#7-re-walk-2026-12-29-on-main-9115f8a0a)) | PASS (token: reissue) |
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
raised it to 1. **#4940 was unmerged on 2026-12-02 and merged on 2026-12-03** (`bdc0435c9`), and `main`'s
`migratecheck` now lists `secret_versions.cache_epoch` in `deliberateColumns`
(`scripts/migrate/migratecheck/main.go:83`). The run above was made before that, so it reported this
table. A `migratecheck` built with the one-line change of #4940 on the same two databases said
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
- The runbook's section 8 says the PostgreSQL-only rows are covered by tests, not a drill. refusal is now run on PostgreSQL (3.4); the epoch fence and the older admin binary are run in section 5
  (MR-3.4, MR-3.6, OB-5.1 to OB-5.3).

Item 3: **PASS**.

## 4. Lost admin and audit-chain break on PostgreSQL

Two runbooks, each command as the page writes it, on a seeded instance with a recovery key generated
beforehand (j5 section 0) and an off-host anchor taken before the incident.

### 4a. Lost admin: [j5-lost-admin.md](../operator/j5-lost-admin.md)

| # | Step and command | Expected (the page) | Actual | Result |
|---|---|---|---|---|
| 4.1 | s0 `admin recovery-key rotate` | `Recovery key generated (generation 1).` + banner | same | PASS |
| 4.2 | s1/s2 `printf '%s' '<key>' \| admin recover-admin --user <email> --recovery-key -` with the server **running** | refused, nothing changed | `... appears to be using this database ... stop it first`; exit 1 | PASS |
| 4.3 | s2 same, server stopped | `Recovered admin account: admin (user id 1).`, `Reset: account state, password, MFA enrollment,`, `0 WebAuthn credential(s), login-lockout state, N active session(s).`, one-time password, `Expires: ... (UTC). After that, login with it is refused ...` | all lines as written; exit 0 | PASS |
| 4.4 | `admin verify-audit` | VALID | VALID, chain one event longer | PASS |
| 4.5 | s3 restart; `keyorix login --server https://127.0.0.1:<port> --ca-file certs/server.crt --username admin` with the one-time password | `Logged in to <url> as admin.` | same | PASS |
| 4.6 | s3 `keyorix secret list` in the setup session | `Finish account setup before continuing: change your password and enrol a second factor (MFA), in either order. (HTTP 403) Next step: ...`, exit 4 | same text, exit 4 | PASS |
| 4.7 | the pre-recovery CLI session | refused | refused | PASS |
| 4.8 | s4 `keyorix mfa enroll`, `keyorix mfa activate` (code + one-time password) | new secret; `MFA enabled. This session stays signed in; other sessions were signed out, ...`; recovery codes shown once | same | PASS |
| 4.9 | s4 `keyorix change-password` | `Password changed. Account setup is complete and this session has ended: run "keyorix login" with the new password and a code from your authenticator app.` | same | PASS |
| 4.10 | s5 `keyorix secret list` before login | `Invalid or expired token (HTTP 401) Next step: run `keyorix login` ...`, exit 3 | same | PASS |
| 4.11 | s5 `keyorix login ...` with the new password and a code | `Logged in ...` | same | PASS |
| 4.12 | s5 the one-time password again | refused | `login failed: Invalid credentials (HTTP 401)`, exit 3 | PASS |
| 4.13 | s5 `keyorix secret list`; `keyorix audit logs --event-type admin.recover_admin` | listing; one event naming the host user | 3 secrets; `admin.recover_admin ... run by host user "<user>" (uid ...), restored account "admin" (user id 1): reactivated, password reset required, MFA cleared, ... session(s) revoked` | PASS |
| 4.14 | seeded secrets, versions, share and machine token afterwards | untouched | all read back | PASS |

The page's own caveat stands: the hidden `Password:` / `Authenticator code` prompts need a terminal, so
the walk fed the password, code and new password through `KEYORIX_PASSWORD`, `KEYORIX_MFA_CODE`,
`KEYORIX_CURRENT_PASSWORD` and `KEYORIX_NEW_PASSWORD` (the page documents these). Item 4a: **PASS**.

### 4b. Audit-chain break, a MODIFIED row: [audit-chain-break-runbook.md](../operator/audit-chain-break-runbook.md)

The server is stopped, `pg_dump` takes the evidence copy (section 2 step 2), then
`UPDATE audit_events SET description = 'edited by hand' WHERE id = 18` is run directly in the database.

| # | Step and command | Expected (the page) | Actual | Result |
|---|---|---|---|---|
| 4.15 | s2.3 `PGPASSWORD=... admin verify-audit --json --pg-dsn "host=... user=... dbname=... sslmode=..." > verify-no-key.json` | exit 1, BROKEN, `first_broken_id` 18, `event #18's recorded entry_hash does not match the row's contents — the row was changed after it was written` | exactly that; `chained_events: 17` | PASS |
| 4.16 | s2.4 `admin audit export-checkpoint-key`, then the same with `--checkpoint-key-file` | still BROKEN, same id | BROKEN, 18 | PASS |
| 4.17 | start the server; `keyorix audit verify` | `Audit chain: BROKEN`, first broken id, "event modified", exit 1 | same | PASS |
| 4.18 | `keyorix audit verify --full` | same, exit 1 | same | PASS |
| 4.19 | `keyorix audit logs --event-type system.audit_chain_verification_failed` | one event appended at first detection | one event | PASS |
| 4.20 | `keyorix audit checkpoint` | refused with 409 | `refusing to checkpoint: a verification failure was recorded at ... (HTTP 409)`; exit 1 | PASS |
| 4.21 | s7 option 3 `admin audit accept-loss --first-broken-id 18 --operator ops --reason INC-12 --evidence-sha256 <digest> --anchor ./anchor.json` | refused, `that is a modified row, not a lost one`, nothing written | `Error: audit loss not accepted: audit event #18 does not verify (...): that is a modified row, not a lost one`; exit 1 | PASS |
| 4.22 | the same with `--confirm` | refused too | same error; exit 1 | PASS |
| 4.23 | `admin verify-audit --checkpoint-key-file ...` afterwards | still BROKEN at #18, no seal | BROKEN, 18; no `SEALED` | PASS |
| 4.24 | s8 "whether `admin backup` accepts a broken chain has not been checked" | (open) | `admin backup` **succeeds** (exit 0); `admin restore` of that archive into an empty database loads it, then its own check prints `verify-audit on the restored database: BROKEN (event #18's ...)` and `Error: the restored database failed automatic audit-chain verification (BROKEN) -- do not trust this restore`, exit 1 | recorded |

**The modified row cannot reach SEALED.** The brief for this proof expected "detect, `accept-loss`
plan/result, sealed" for a modified row; the runbook says (and 4.21 to 4.23 show on PostgreSQL) that
`accept-loss` refuses a modified row and the chain stays BROKEN (#4824, product decision pending). So
the sealed path was walked on a **deleted** row, below. The runbook is right and the brief's
expectation was wrong; there is no runbook defect in 4.15 to 4.23.

### 4c. Audit-chain break, a DELETED row: seal it

Fresh instance, anchor and checkpoint key exported, then `DELETE FROM audit_events WHERE id = 17`.

| # | Step and command | Expected (the page) | Actual | Result |
|---|---|---|---|---|
| 4.25 | s2.3 `admin verify-audit --json --pg-dsn ...` | BROKEN at the row **after** the hole: `event #18's prev_hash does not link to the preceding event (row inserted, deleted, or reordered)` | exactly that; `chained_events: 16` | PASS |
| 4.26 | s7 `accept-loss --first-broken-id 19 ...` (wrong id) | refused | `the walk breaks at audit event #18, not at #19` ; exit 1 | PASS |
| 4.27 | s7 `accept-loss --first-broken-id 18 --operator "ops" --reason "INC-12" --evidence-sha256 <digest> --anchor anchor.json` (plan) | `Seal #1 accepts 1 event(s) between audit event #16 and #18.`, anchor authenticated, `Error: nothing was written: re-run with --confirm to accept this loss`, exit 1 | same lines; exit 1; the chain still reads BROKEN afterwards | PASS |
| 4.28 | same with `--confirm` | `Writing the seal record, the audit event, a fresh checkpoint and the verification state...`, `Accepted: seal #1 (record ...). New checkpoint #N certifies ...`, `Next: start the server. ...` | same three lines; exit 0 | PASS |
| 4.29 | `admin verify-audit --checkpoint-key-file ... --anchor ...` | `Verdict: SEALED`, exit 4, seal listed, authenticated | same; `Accepted audit losses (seals): 1 recorded, authenticated: true` | PASS |
| 4.30 | the same without the key | BROKEN, `the audit seal record cannot be trusted: no --checkpoint-key-file was supplied` | exactly that; exit 1 | PASS |
| 4.31 | start; `keyorix audit verify`, `--full` | `not_proven` until a full verification completes, then `sealed`, exit 4 | `Audit chain: SEALED`, exit 4, from the first call after the start (`not_proven` not seen: the start's own full walk had finished) | PASS (wording nit, see report) |
| 4.32 | `keyorix audit logs --event-type system.audit_loss_accepted` | one event | one event naming `ops` | PASS |
| 4.33 | `keyorix audit checkpoint`, then `admin audit export-checkpoint` | checkpoints resume; fresh anchor | both exit 0 | PASS |
| 4.34 | `verify-audit --checkpoint-key-file ... --anchor <fresh anchor>` | SEALED, anchor authenticated | SEALED, exit 4; the seal's own anchor line reads `DIFFERS from the supplied --anchor ... that is another file` (it compares with the anchor named at acceptance, not the fresh one) | PASS (wording nit, see report) |

Item 4: **PASS** (4a, 4b, 4c). The runbooks match the product on PostgreSQL; the three wording points
(4.24, 4.31, 4.34) are corrections for `audit-chain-break-runbook.md`, listed in the session report
because that page belongs to AUDIT-OPS-TAILS-DEC-1.

## 5. Second pass: several replicas, an older binary, interactive prompts, an SSO administrator

Session PG-MULTIREPLICA-PROOF-DEC-1 (backlog R1.11, the items section 1 to 4 left under "Pending e2e VM" (now "Still pending")
that need no container), run 2026-12-02 on the same Mac with `keyorix-server` and `keyorix` built from
`main` at `0ab0b7b51`, PostgreSQL 16.16 on loopback (`sslmode=disable`). One database served the whole
pass; it was emptied with `DROP SCHEMA public CASCADE; CREATE SCHEMA public;` between the walks (the
step [upgrade-rollback.md](../operator/upgrade-rollback.md) 4B names), with nothing running on it. The
database URL came only from `KEYORIX_TEST_PG_DSN`. Every walk is a script that starts and stops its own
servers, so it is one time-limited job; the rows below are its `RESULT` lines. No timings are recorded.

### 5.1 Two replicas on one database

`scripts/pg-migration-proof/multireplica.sh`: two `keyorix-server` processes on two loopback ports, both
with `storage.encryption.key_dir_lock: database` ([multi-replica-keys.md](../multi-replica-keys.md)), one
database. B's directory is a copy of A's (config, certificate, key files), as a second host would have it.

```
KEYORIX_TEST_PG_DSN=<url of an empty database> DRILL_SERVER_BIN=<keyorix-server> DRILL_CLI_BIN=<keyorix> \
  scripts/pg-migration-proof/multireplica.sh        # last line: PG MULTIREPLICA WALK PASSED
```

Writes, reads and the audit chain through both replicas:

| # | Command | Expected | Actual | Result |
|---|---|---|---|---|
| MR-1.1 | start A and B; through A: `keyorix system init`, MFA enrolment, 2 projects, 3 secrets (one with 3 versions), a user, a share, a machine identity and token | both healthy | both `/health` healthy, data seeded | PASS |
| MR-1.2 | through B: `keyorix login` (password and TOTP), `secret get --id 1..3 --show-value`, `secret versions --id 1`, `share list --secret-id 1`, the machine token reading secret 1 over the API | what A wrote | every value equal, 3 versions, share and token intact | PASS |
| MR-1.3 | `keyorix secret create` through B, `secret get --show-value` through A | the value B wrote | equal | PASS |
| MR-1.4 | `keyorix audit verify --full` through A, then through B | VALID | `Audit chain: VALID` on both | PASS |

Key operations beside running replicas (each command is `keyorix-server admin ... --config ./keyorix.yaml` in A's directory):

| # | Command | Expected | Actual | Result |
|---|---|---|---|---|
| MR-2.1 | `encryption rotate --confirm`, A and B running | refused | `Error: a Keyorix server (or another admin command) appears to be using this database (another process holds this database (a live server, or another admin command) via postgres advisory lock 872342) ...`, exit 1 | PASS |
| MR-2.2 | the same with `--force` | refused | `Error: could not acquire this database's exclusive lock (...), and --force cannot override it with storage.encryption.key_dir_lock: database: running replicas hold no key-directory lock, so this lock is what keeps admin commands away from them. Stop every replica first (scale to 0); ...`, exit 1 | PASS |
| MR-2.3 | `encryption rotate-kek --confirm` (new passphrase in `KEYORIX_NEW_MASTER_PASSWORD`), A and B running | refused | the 2.1 text, exit 1 | PASS |
| MR-2.4 | A stopped, B still running: `encryption rotate --confirm` on A | refused (B holds the presence lock too) | the 2.1 text, exit 1 | PASS |
| MR-2.5 | `keyorix secret get --id 1` through B meanwhile | B keeps serving | reads | PASS |

DEK rotation on A, with both replicas stopped, and what B does until its key set is refreshed:

| # | Command | Expected | Actual | Result |
|---|---|---|---|---|
| MR-3.1 | `encryption rotate --dry-run` on A | dry run | exit 0 | PASS |
| MR-3.2 | `encryption rotate --confirm` on A | rotated | `DEK rotation: encrypted writes are now refused on every replica; waiting 10s for replicas to observe it`, `Sweep committed: 6 secret_versions, ... 1 mfa_secrets ...`, `DEK rotated successfully`, exit 0 | PASS |
| MR-3.3 | compare the key directories | A's `dek.key` is new, B's directory is untouched | `dek.key dek.lock kek.salt keyset.manifest.json` on B, old | PASS |
| MR-3.4 | start `keyorix-server` on B's old key set | refused at start | `refusing to start: this server's DEK is not the DEK the database is encrypted under: the database's DEK epoch is "<fingerprint>", this server's DEK fingerprint is "<fingerprint>". The DEK was rotated on another host (or this host has another installation's key files): copy ...`; the process exits | PASS |
| MR-3.5 | `admin verify-audit` from B's old key directory | VALID (the chain does not depend on the DEK) | `Verdict: VALID` | PASS |
| MR-3.6 | copy only A's `dek.key` to B (the runbook says never to), start B | refused | `key file consistency: key material does not match the key-set manifest keys/keyset.manifest.json: keys/dek.key (recorded by first-boot at generation 1) -- these files come from a different generation than the rest of the set ...` | PASS |
| MR-3.7 | copy A's whole `keys/` to B, start A and B | both start | both healthy | PASS |
| MR-3.8 | through both: every seeded secret, the versions, the share, the machine token, and the secret written through B before the rotation | all read | all equal | PASS |
| MR-3.9 | `secret create` through A under the new DEK, `secret get` through B | the value | equal | PASS |
| MR-3.10 | `keyorix audit verify --full` through A and B | VALID | `Audit chain: VALID` on both | PASS |

**What B does between the rotation and its refresh.** A replica cannot be running when the rotation starts
(MR-2.1 to MR-2.4: a rotation takes the presence lock exclusively and `--force` cannot override it with
`key_dir_lock: database`), so the "fence" line of MR-3.2 is the rotation's own protocol, not something a
live B has to react to. Until B's key directory is refreshed, B is simply a replica that cannot start:
MR-3.4 (old key set: the DEK epoch) and MR-3.6 (new `dek.key` without the new `keyset.manifest.json`: the
manifest). Its offline `verify-audit` still works (MR-3.5). With the whole key set copied (MR-3.7 to
MR-3.10) it serves the rotated data.

Master passphrase change on A, with both replicas stopped:

| # | Command | Expected | Actual | Result |
|---|---|---|---|---|
| MR-4.1 | `encryption rotate-kek --confirm` on A | re-wrapped | `KEK rotation complete`, exit 0 | PASS |
| MR-4.3 | copy A's whole `keys/` to B, start both with the new passphrase | both start | both healthy | PASS |
| MR-4.4 | through both: every seeded secret | all read | all equal | PASS |
| MR-4.5 | `keyorix audit verify --full` through A and B | VALID | `Audit chain: VALID` on both | PASS |
| MR-4.6 | both stopped: `admin verify-audit` from A's and from B's directory | VALID | `Verdict: VALID` twice | PASS |

(There is no MR-4.2: the experiment that was 4.2 in the first runs moved to MR-5 because it can leave the
audit chain BROKEN, so it runs last.)

**A replica that missed `rotate-kek` was not refused, and broke the audit status
([#4992](https://github.com/keyorixhq/keyorix/issues/4992)).** B on its pre-rotation key files with the
old passphrase, started after A's `rotate-kek`. The table is the 2026-12-02 run, before the KEK epoch fence
(#5040):

| # | Command | Expected | Actual | Result |
|---|---|---|---|---|
| MR-5.1 | start `keyorix-server` on B's pre-`rotate-kek` key files with the old passphrase | refused, as for the DEK (MR-3.4) | **not refused**: it starts and serves (the DEK and its epoch did not change, so the DEK-epoch check passes). Its log: `SECURITY: audit verification state discontinuity (other key epoch): the persisted verification state fails its signature under the current key version "ack-..." and claims key version "ack-..." (a key change that did not carry the state over, or a relabelled row)`, then `Audit checkpoint written: #3 ...` | **FINDING** |
| MR-5.2 | stop B, start A on the new key set, `keyorix audit verify --full` | VALID | `Audit chain: BROKEN`, `first broken id: 0`, `reason: audit verification state discontinuity (other key epoch) ... This alarm is sticky; no verification clears it` | **FINDING** |

No row was lost or changed: the alarm is about the verification state B re-signed under the old key.

Since the fence, the walk asserts both rows and fails on either (KEK-ROTATE-FENCE-DEC-1): MR-5.1 passes only
when B exits at start with the KEK epoch refusal (naming `rotate-kek` and `kek.salt`) and its log has no
`Audit checkpoint written` or `Audit rolling verification` line; MR-5.2 passes only on `Audit chain: VALID`.
Re-run 2026-12-06 with the server binary of `main` `e173da7c2` (PostgreSQL 16, native, no container): `MR-5.1 PASS` (`refusing to
start: this server's KEK is not the KEK the database is under ...`), `MR-5.2 PASS`, `PG MULTIREPLICA WALK
PASSED`. On a released binary without the fence (v0.97.0 and older) the 2026-12-02 behaviour above still
applies: after `rotate-kek` copy the new key files and the new passphrase to **every** replica before any
starts, and delete the old ones.

Item 1: **PASS** for the walk (26 steps, 0 failed); one **FINDING** (MR-5.1, MR-5.2, #4992), fixed and
asserted since (above). A replica on
another host, containers and Kubernetes (the Secret-mode walk `scripts/k8s-e2e/multi-replica-secret.sh`) stay
under "Still pending".

### 5.2 An older binary against the migrated database

`scripts/pg-migration-proof/older-binary.sh`: the current binary provisions an install on PostgreSQL
(config, keys, schema, the seed data of the drills) and stops. Then `keyorix-server` **v0.96.3** is run
against that database: the GitHub release binary `keyorix-server_darwin_arm64`, its SHA-256 equal to the
line in the release's `checksums.txt` (the signature of that file was not verified). The database holds `schema_epoch` 10 and
`schema_min_compatible_epoch` 3; v0.96.3's own schema epoch is 2. A first attempt with the current
config was refused by the older config reader (`field key_dir_lock not found in type
config.EncryptionConfig`), which says nothing about the schema; the walk therefore starts the older
binary on a copy of the instance with that one key removed, so that what stops it is the schema check.

```
KEYORIX_TEST_PG_DSN=<url of an empty database> DRILL_SERVER_BIN=<keyorix-server> DRILL_CLI_BIN=<keyorix> \
  MR_OLD_SERVER_BIN=<v0.96.3 keyorix-server> scripts/pg-migration-proof/older-binary.sh   # PG OLDER BINARY WALK PASSED
```

"Fingerprint" is, taken with a query before and after: the `system_metadata` rows (except the scheduler's),
the number of `audit_events` and the hash of every `entry_hash` in id order, the number of secrets and a
hash of every secret version's ciphertext, the number of users.

| # | Command | Expected | Actual | Result |
|---|---|---|---|---|
| OB-1.1 | current binary: `admin init`, `encryption init`, `migrate`, start, seed, stop; `admin verify-audit` | install on PostgreSQL | `schema_epoch=10 schema_min_compatible_epoch=3`, `Verdict: VALID` | PASS |
| OB-2.1 | start `keyorix-server` v0.96.3 against the database | refuses | `failed to initialize core service: failed to initialize storage: failed to migrate database: database declares a minimum compatible schema epoch of 3 (database schema epoch 10), above this binary's schema epoch 2 (floor recorded at <time>, <age> ago) -- a migration this database has already applied was declared unsafe for binaries this old, so this binary must not run against it. If this is a rolling upgrade, this pod is expected to be replaced by the new image; if this binary was rolled back, roll forward to a version with schema epoch 3 or later, or restore a backup taken before the newer version ran. Refusing to start (ADR-101)`; the process exits | PASS |
| OB-2.2 | the fingerprint before and after OB-2.1 | identical | identical | PASS |
| OB-3.1 | v0.96.3 `admin migrate --config ./keyorix.yaml` | refuses | `Error: migration failed: failed to migrate database: database declares a minimum compatible schema epoch of 3 ...` (the OB-2.1 text), exit 1; fingerprint unchanged | PASS |
| OB-3.2 | v0.96.3 `admin verify-audit` | read only | exit 0, `Generated at ... by auditverify/v1`; fingerprint unchanged | PASS (read only; not refused) |
| OB-3.3 | v0.96.3 `admin encryption rotate --dry-run` | read only | `Dry run complete -- no changes were made`, exit 0; fingerprint unchanged | PASS (read only; not refused) |
| OB-4.1 | the current binary starts again: every seeded secret, the versions, the share and the machine token read; `keyorix audit verify --full` | unchanged | all read; `Audit chain: VALID` | PASS |

The schema floor stops the older **server** and the older `admin migrate` and nothing was written
(OB-2.1 to OB-3.1). It does not stop an older `admin` command that never migrates: `verify-audit` and
`encryption rotate --dry-run` ran (OB-3.2, OB-3.3), and both are read-only.

The last step changes the database, so it runs last:

| # | Command | Expected | Actual | Result |
|---|---|---|---|---|
| OB-5.1 | v0.96.3 `admin encryption rotate --confirm` | refused (the brief's expectation) | **not refused**: exit 0, the whole database re-encrypted under a new DEK; `note: could not record this action to the audit chain (database not usable: failed to migrate database: database declares a minimum compatible schema epoch of 3 ...)` | KNOWN |
| OB-5.2 | current binary started on the key set v0.96.3 wrote | refused | refused at start, exit 78: `key file consistency: key material does not match the key-set manifest keys/keyset.manifest.json: keys/dek.key (recorded by first-boot at generation 1) -- these files come from a different generation than the rest of the set ...` (the manifest still names the DEK from before the rotation) | PASS |
| OB-5.3 | current binary started on its own, pre-rotation key set (the epoch row still names that DEK), `keyorix secret get --id 1 --show-value` | | it starts; the read fails: `Error: get secret: Failed to get secret value (HTTP 500)` (every row is under the new DEK) | KNOWN |

OB-5.1 to OB-5.3 are exactly the "Rotated with an older admin binary" row of
[key-rotation-runbook.md](../operator/key-rotation-runbook.md) section 6 and its section 2 step 7
(v0.96.x does not read `dek.rotation_protocol`, so "never rotate with an N-1 admin binary" is the only
protection for it): `KNOWN`, not a new defect, and no issue is filed for it. Nothing in the current schema can change what
a released v0.96.3 binary does; a database-side guard (a trigger on `secret_versions`) would be a new
design, and the recovery stays the runbook's (restore the pre-rotation archive with `--allow-rollback`).
What the walk adds: the older rotation leaves **no audit event** (the line above), so on the chain
side it does not show; and the key set it writes is refused by the current binary at the manifest check,
while the old key set starts and cannot read.

Item 2: **PASS**: the older server refuses and writes nothing (OB-2.1, OB-2.2); the older `migrate` refuses
(OB-3.1); the older admin `encryption rotate --confirm` is the documented, unfixable-in-v0.96.x exception
(OB-5.1 to OB-5.3).

### 5.3 Interactive prompts under a real terminal: run on the e2e VM (section 6.3)

**Not run in the sandbox session; run later on the e2e VM, results in [6.3](#63-interactive-prompts-under-a-real-pty-section-53-rows-run).** The sandbox session had no terminal and could not make one:

```
$ python3 -I -c 'import pty; pty.fork()'
OSError: out of pty devices
$ script -q /dev/null tty
script: openpty: Operation not permitted
```

The sandbox denies `/dev/ptmx`, so neither the standard-library `pty` module nor `script(1)` can open
a pseudo-terminal, and nothing was tried around that. No prompt below was seen on a terminal; the
`Password:`, `Authenticator code` and passphrase prompts are still proven only through the documented
environment variables (sections 1 and 4). The "Result" column below is what the sandbox session knew; the
rows were run on the e2e VM and are in 6.3.

What reading the code says each prompt does, so the run knows what to look for (`cli/cmd/login.go`,
`cli/cmd/mfa.go`, `internal/crypto/passphrase.go`). "Hidden" means the prompt calls
`term.ReadPassword` when stdin is a terminal; "line" means it reads a line with the terminal in its
default mode, which echoes what is typed.

| # | Command to run on a terminal | Prompt | Expected from the code | Result |
|---|---|---|---|---|
| 5.3.1 | `keyorix login --server https://127.0.0.1:<port> --username admin` (no `KEYORIX_PASSWORD`, no `KEYORIX_MFA_CODE`) | `Password: ` | hidden | PASS (6.3) |
| 5.3.2 | the same, an MFA account | `Authenticator code (or an unused recovery code): ` | hidden | PASS (6.3) |
| 5.3.3 | `keyorix mfa enroll`, then `keyorix mfa activate` (no `KEYORIX_MFA_CODE`, no `KEYORIX_PASSWORD`) | `Enter TOTP code from your authenticator app: ` | hidden (was **line: the code is echoed** before CLI-PROMPT-ECHO-1) | FAIL on v0.97.0; PASS on `main` (6.3a, pty run, hidden, exit 0) |
| 5.3.4 | the same | `Account password: ` | hidden | PASS (6.3) |
| 5.3.5 | `keyorix mfa stepup` | `Enter TOTP or recovery code: ` | hidden (was **line: a recovery code typed here is echoed** before CLI-PROMPT-ECHO-1) | FAIL on v0.97.0; PASS on `main` (6.3a, pty run, hidden for a TOTP code and for a recovery code, exit 0) |
| 5.3.6 | `keyorix change-password` | `Current password: `, `New password: `, `Confirm new password: ` | hidden | PASS (6.3) |
| 5.3.7 | `keyorix secret create --name x --interactive` | `Secret value (hidden): `, `Confirm secret value (hidden): ` | hidden | PASS (6.3) |
| 5.3.8 | `keyorix-server admin audit export-checkpoint-key --passphrase-stdin --output ./k` on a terminal | `Master passphrase: ` | hidden | PASS (6.3) |
| 5.3.9 | `keyorix-server admin encryption rotate-kek --confirm --passphrase-stdin --new-passphrase-stdin` on a terminal (every replica stopped) | in this order: `Current master passphrase: ` (once), `New master passphrase: `, `Confirm new master passphrase: ` | all three hidden. Two different entries at the last two prompts: the command exits non-zero with `the two passphrases do not match; nothing was changed, run the command again` before any key file is touched; an empty entry gives `no passphrase entered`. The current passphrase is checked only after the new one is confirmed, so a wrong current passphrase is reported after all three entries. Unit tests (`internal/crypto/passphrase_confirm_test.go`, through the terminal seams, no pty) already cover the labels, their order, the confirmation, the mismatch and empty-entry refusals, that both entries are wiped, and that the typed text is not written to stderr; they also cover that piped stdin, a file, an fd and the environment are never asked twice. Only the terminal run covers: the characters are not shown on screen at any of the three prompts, and the mismatch is rejected on screen with a non-zero exit from the real command | PASS on main (6.3) |
| 5.3.10 | any of the above, the prompt left unanswered | the prompt text | no command may hang silently: the prompt is on screen before it waits | PASS (6.3) |

Rows 5.3.3 and 5.3.5 (`mfa activate`, `mfa stepup`) read with `promptLine` and echoed the code until
CLI-PROMPT-ECHO-1: a TOTP code is one-time, a recovery code is a long-lived credential until used. They
now read through `promptSecretLine`, the same no-echo path as the password prompts; a unit test
(`TestCodePrompts_HiddenOnTerminal`) drives each code prompt with stdin simulated as a terminal and
asserts the code is not written to the output stream. The screen was then confirmed on a real pty with a
`main` build (6.3a): both rows PASS.

Row 5.3.9 was written before #5065, which gave `rotate-kek` distinct labels for the current and the new
passphrase and a confirmation of the new one (`internal/crypto/passphrase.go`, `AsCurrent` / `AsNew`,
called from `internal/encryptionops/kek.go`). `TestCodePrompts_HiddenOnTerminal` covers only the MFA code
prompts (rows 5.3.3 and 5.3.5), not these; the passphrase prompts are covered by
`TestResolvePassphrase_NewFromTerminal_IsConfirmed` and its siblings, which replace the terminal read with
a stub. So the row stays pending e2e VM for the same reason: only a real terminal shows that the
characters are hidden and that the mismatch is rejected on screen. Row 5.3.8 is unchanged: a command
that reads one passphrase keeps `Master passphrase: `.

How to run it: type the commands above in a terminal against a running server (sections 1 and 4 show
the set-up), and note for each prompt whether the characters appear and whether the command returns.
A pty driver for this (answers the prompts from environment variable names so no secret is on a
command line, reads the terminal's own echo flag at each prompt, reports a hang) is saved with the
session report as `PG-MULTIREPLICA-PROOF-DEC-1-ptyrun.py`; it was written here and could not be run, so
it is not committed.

Item 3: run on the e2e VM, see 6.3.

### 5.4 Lost admin with an SSO-created account

[j5-lost-admin.md](../operator/j5-lost-admin.md) for an install whose only administrator was created by
the identity provider. `scripts/drills/recover-admin-sso.sh` (new, with a row in
`scripts/drills/README.md`) walks it on SQLite and on PostgreSQL:

```
DRILL_BACKEND=postgres DRILL_PG_DSN_FILE=<file holding the url of an empty database> \
  DRILL_SERVER_BIN=<keyorix-server> DRILL_CLI_BIN=<keyorix> scripts/drills/recover-admin-sso.sh   # RECOVER ADMIN SSO DRILL PASSED
```

**What is real and what is seeded.** There is no identity provider in the session, so the account is
written into the database in the shape a JIT-provisioned SSO account has (the shape of
`server/admin/recover_admin_sso_only_test.go`, which runs on in-memory SQLite only): a provider-scoped
external id, no password hash, admin held through an IdP-synced group and no direct role. That is SQL
(`INSERT INTO users / groups / group_roles / user_groups`, then `UPDATE users SET is_active = false` for the
bootstrap admin so that the SSO account is the only active administrator). Every step after that is the
product's own commands. The IdP login itself (Keycloak) is `scripts/e2e/journeys/journey5_sso_login_test.go`
and needs the e2e VM.

| # | Command | Expected | Actual | Result |
|---|---|---|---|---|
| SSO-1 | seed through the CLI (local admin, MFA, 3 secrets, share, machine token), stop; insert the SSO account `ada` (external id `sso:corp:corp\|123`, empty password hash, active), group `idp-admins` with the built-in `admin` role, `ada` in the group; disable the bootstrap admin | the SSO account is the only active administrator, with no direct role | user id 3, 0 direct `user_roles` rows | PASS |
| SSO-2 | start; `keyorix login --username ada` with a password | refused: the account has none | refused | PASS |
| SSO-3 | stop; `admin verify-audit`; `admin recovery-key rotate` | VALID; a key | VALID; key (not printed) | PASS |
| SSO-4 | `printf '%s' '<key>' \| admin recover-admin --user ada@corp.example --recovery-key -` | one-time password, expiry | `Recovered admin account: ada (user id 3).`, a one-time password, `Expires: ... (UTC)`; exit 0 | PASS |
| SSO-5 | `admin verify-audit`; the account's external id | VALID, two events longer; id unchanged | VALID, the chain grew by 2; `sso:corp:corp\|123` unchanged | PASS |
| SSO-6 | restart; `keyorix login --username ada` with the one-time password; `keyorix project list` | a setup session that can do nothing else | `Finish account setup before continuing: change your password and enrol a second factor (MFA), in either order. (HTTP 403)`, exit 4 | PASS |
| SSO-7 | `keyorix mfa enroll`, `keyorix mfa activate`, `keyorix change-password` (the documented environment variables) | MFA on, setup ended | `MFA enabled`, then `session has ended` | PASS |
| SSO-8 | the one-time password; the new password alone; the new password and a code; then `keyorix user list` and `keyorix secret get --id 1 --show-value` | refused; refused; full access | refused; refused; both work; external id still `sso:corp:corp\|123` | PASS |
| SSO-9 | `keyorix audit logs`; stop; `admin verify-audit` | `admin.recover_admin` (host user named) and `auth.account_setup_completed`; VALID | present; `Verdict: VALID` | PASS |

The same script passed on SQLite in a separate run (a temporary SQLite file, not this database).

Item 4a: **PASS** on PostgreSQL. Not shown, and still pending: the IdP login and the group sync that
precede and follow it (does the next SSO login keep the recovered password and the admin group), and the
SCIM-provisioned variant (`pending_first_login`).

### 5.5 Accept-loss drill step 6 on PostgreSQL

`DRILL_BACKEND=postgres scripts/drills/accept-loss.sh` on kpg (PostgreSQL, native, 2026-12-06,
PG-WITNESS-READERS-1 branch): **ACCEPT-LOSS DRILL PASSED** with all nine steps run; step 6 no longer
ends in `SKIP postgres`.

Step 6 (AUDIT-SEAL-TAILS-1 finding 2) rolls the database's metadata back below a witness and deletes
rows, so that only the witness still certifies the tail. On SQLite the witness is the host file
`.audit-highwater-witness`. PostgreSQL has none (`wireAuditHighWaterWitness` sets it only for
`storage.type` `local` or `sqlite`), so its leg uses the witness of
[ADR-129](../adr-129-postgres-audit-witness-restore-accept-loss.md) §5.1: a directory filled by
`admin audit export-checkpoint --output <dir>/<file>.json`, read by `admin audit accept-loss
--anchor-dir <dir>`. On this run:

```
==> 6. witness above the database (finding 2; PostgreSQL: the anchor directory, ADR-129)
    ok: anchor .../inst/anchors/anchor-step6.json certifies through #69
    ok: anchor head not named: refused naming the file and #69, directory unchanged
    ok: plan counts the anchor: certified before the loss: 68 events through #69 (anchor file anchors/anchor-step6.json)
    ok: sealed #2; the anchor directory is unchanged and the command asks for a fresh export
    ok: verify-audit exit 4: Verdict: SEALED
```

The drill compares the directory's listing and SHA-256 sums before and after the refusal, the plan and
the confirmed acceptance: the command never writes there (ADR-129 requirement 4).

What this does **not** show: the drill run predates
[#5249](https://github.com/keyorixhq/keyorix/issues/5249) and does not set `audit.anchor_publication.dir`,
so its directory holds only what the drill's exports put there, and no server reads it. Since #5249 a
server with that key publishes every checkpoint into the directory and reads the newest anchor back
(ADR-127 steps 1-4 and A1.4; the rows below the table). The design issue #5016 is closed.

What the PostgreSQL witness is, in one place (every row names its proof; a row without one is not claimed):

| Statement | Proof |
|---|---|
| The witness is a directory of `export-checkpoint` files outside the database, filled by the operator's scheduled exports or, with `audit.anchor_publication.dir` set, by the server; `admin restore` and `accept-loss` never write, rename or remove a file in it | `TestAcceptLoss_AnchorDir_NeverWritesOrRemovesFiles`; drill step 6 compares listing and SHA-256 sums; ADR-129 requirement 4 |
| `accept-loss` refuses a plan that does not name a head an anchor in a passed directory certifies, naming the file | `TestAcceptLoss_AnchorDir_IsTheWitness`, `TestAcceptLoss_Postgres_AnchorFlagRefusesUnnamedHead` |
| `accept-loss` refuses an anchor directory that is missing or unreadable, and an anchor under a seal list the database does not hold (a rollback) | `TestAcceptLoss_AnchorDir_MissingOrUnreadable_Refused`, `TestAcceptLoss_AnchorDir_SealListNotHeld_RefusedAsRollback` |
| An anchor signed under another key epoch (after `rotate-kek`) or a stale replica is listed and not counted, not a refusal | `TestAcceptLoss_AnchorDir_ForeignEpochOnly_NoteNotRefusal` |
| `admin restore` refuses an archive behind the newest anchor of a passed directory unless `--allow-rollback`; the reference is the highest of key-dir witness, anchor and destination | `TestAdminRestore_Postgres_OlderThanNewestAnchor_Refused`, `TestAdminRestore_AnchorDir_MaxOfAllReferences`, `TestAdminRestore_AnchorDir_FailClosedCases` |
| A deliberate `--allow-rollback` leaves the anchors in place and prints the `accept-loss` hint | `TestAdminRestore_AllowRollback_LeavesAnchorsAndPrintsAcceptLossHint` |
| Several replicas with one local directory each: pass every directory, the newest anchor of all wins; both commands print the directories read and tell the operator to collect every replica's directory | `TestAcceptLoss_AnchorDirs_TwoReplicaDirsNewestWins`; the printed hint is in `internal/core/audit_seal_accept_anchors.go` and `server/admin/restore_anchor_dir.go` (no test asserts its wording) |
| With `audit.anchor_publication.dir` set, the server publishes each checkpoint after it commits, as a new file it never overwrites; a failed publication never fails the checkpoint | `TestAnchorPublish_AfterCommitOnly`, `TestPublishAnchorFile_ExclusiveIdenticalBytesOnly`, `TestAnchorPublish_FailureNeverFailsCheckpoint`, `TestAnchorPublish_TwoCoresOnePGDatabase_DistinctFiles` |
| A whole-trail rollback made while no server runs reads `BROKEN` at the next start, and that server refuses to certify the shorter trail; if new events were written past the anchor's count before the check, full verification still reads `BROKEN` ("certified head was rewritten"), also after a checkpoint was published over the fork | `TestRollbackProof_WholeSnapshotRestored_DetectedWithAnchorDir`, `TestRollbackProof_WholeSnapshotRestoredThenReplayed_DetectedWithAnchorDir`, `TestRollbackProof_ReplayedThenCheckpointed_OlderAnchorStillChecked` |
| `admin verify-audit --anchor-dir` reads the same rollback `BROKEN` offline, with every server stopped | `TestVerifyAudit_AnchorDir_WholeFileRollback_Broken`, `TestAnchorDir_SnapshotRollback_Broken`, `TestAnchorDir_PerReplicaDirsMerged` |
| A missing or unreadable directory refuses the start; one where no anchor authenticates reads `not_proven`, never `VALID` | `TestWireAuditAnchorPublication_MissingDirRefusesStart`, `TestAnchorRead_UnreadableAtRuntime_NotProven`, `TestAnchorRead_NoneAuthenticates_NotProven`, `TestAnchorDir_OnlyForeignEpoch_Indeterminate` |
| Turning it on over an existing trail publishes a catch-up anchor and records `system.audit_anchor_publication_enabled` once; with that marker present, an emptied directory reads `BROKEN` and is not refilled by the server | `TestAnchorEnable_PreExistingTrail_CatchUpAndMarkerOnce`, `TestAnchorEnable_NoCheckpointYet_MarkerWaitsForFirstAnchor`, `TestAnchorRead_MarkerWithoutAnchors_Broken` |
| On PostgreSQL with the key unset, `admin validate --posture` says "audit anchor publication is off: a whole-trail rollback is not detected" | `TestPosture_AuditAnchorPublication` |

Still **not** detected on PostgreSQL: with `audit.anchor_publication.dir` unset, a whole-trail rollback
made while no server runs, read through `audit verify`, `audit verify --full` or `admin verify-audit`
without `--anchor` or `--anchor-dir`; with it set or without it, a rollback to a point after the newest
anchor, and a snapshot that rolls the directory back together with the database (A1.3 row 1). A set of
replica directories that is not shared or not collected in full gives a lower reference and so a wider
window, never a false refusal (ADR-129 §5.5, ADR-127 A1.3 row 2; stated by the ADRs, not asserted by a
test); `TestAnchorDir_PerReplicaDirsMerged` shows the merged set. A pod-local directory is lost with the
pod (A1.3 row 3). The Helm chart refuses that shape: `audit.anchorPublication` renders a PVC (or takes an
`existingClaim`) and fails when there is neither, or when the claim is the database's or the keys' volume
([#5255](https://github.com/keyorixhq/keyorix/issues/5255); `TestHelmAnchorPublication_WrongShapeIsRefused`
in `deploy`, a render check, the cluster run pending the e2e VM). The
gap is **closed for an install with the key set on a directory outside the database's snapshot**
([#5249](https://github.com/keyorixhq/keyorix/issues/5249)); without the key it is narrowed only, and the
posture line above says so. The container leg of these runs is pending the e2e VM.

`admin restore --anchor-dir <dir>` (ADR-129 §5.3, §5.4; PG-WITNESS-RESTORE-1) reads the same directory:
the newest anchor that authenticates under the archive's checkpoint key and seal list joins the key-dir
witness and the destination database as a reference, and an archive behind it is refused without
`--allow-rollback`, naming the file. With `--allow-rollback` the anchors stay and the warning says to
account for the events beyond the archive with `accept-loss`; until servers read anchors at start
(ADR-127 step 3) the restored server starts `VALID`. Shown by the `server/admin` tests
`TestAdminRestore_Postgres_OlderThanNewestAnchor_Refused`, `TestAdminRestore_AnchorDir_MaxOfAllReferences`,
`TestAdminRestore_AllowRollback_LeavesAnchorsAndPrintsAcceptLossHint` and
`TestAdminRestore_AnchorDir_FailClosedCases`, each on SQLite and on PostgreSQL (kpg, native). Not shown:
a `backup-restore.sh` drill step with the directory, and the container leg (pending e2e VM).

Item 4b: **PASS** (drill green on PostgreSQL; step 6 not removable, reason verified and now asserted).

## 6. Container install on the e2e VM

Session PG-CONTAINER-DRILL-1, 2026-12-09, on the e2e VM (Debian, kernel 6.12, Docker Engine with the
Compose plugin, 4 CPUs, a shared disk). Everything ran through `docker compose --profile tls` from a
clone of the release tag, with the documented commands of [pilot-install.md](pilot-install.md); the
CLI ran on the host against Caddy's internal CA (`KEYORIX_DOMAIN=localhost`). `audit_durability: strict`,
`ssl_mode: verify-full` (the bundled PostgreSQL's own certificate), MFA on. Two runs:
v0.97.0 on the bundled `postgres:15-alpine` (install, backup, upgrade to `main` at `2547cd92b`,
rollback restore) and v0.97.0 on `postgres:16-alpine` through a one-line `docker-compose.override.yml`
(install, prompts, posture, backup, restore). Passwords, the TOTP secret, master passphrases and the
recovery key were generated for the run, kept in 0600 files on the VM and are not shown; the VM
directory and all volumes were deleted afterwards.

### 6.1 Install, posture, backup, restore

| # | Step (as pilot-install.md writes it) | Expected | Observed | Result |
|---|---|---|---|---|
| 6.1.1 | step 2 `init-secrets.sh`, `sudo chown root:<gid> secrets/*`; step 3 `audit_durability: strict` | files written, none printed | as expected | PASS |
| 6.1.2 | step 4 `up -d` (PG 15, then PG 16) | backend healthy, `Admin bootstrap complete.` | healthy on both; `select version()` on the override run: `PostgreSQL 16.15` (the `postgres:16-alpine` container of this run; the native run in sections 1-4 used 16.16), `show ssl`: `on`; backend config `verify-full` | PASS |
| 6.1.3 | step 5, in a pty (6.3) | MFA enrolled, own password set | exit 0 on each prompt walk | PASS |
| 6.1.4 | step 7 `admin validate --posture` after step 5 | `No deviations found.` | PG 16: `No deviations found.`, exit 0. (Run before step 5 it listed one deviation, `admin-mfa`: the order of the page matters.) | PASS |
| 6.1.5 | step 8 backup, `exec -T ... cat` out of the tmpfs | archive, audit anchor | `created backup archive /tmp/backup.tar.gz (80 table(s), 155 row(s), 2 key file(s))`; anchor `exported audit checkpoint (chained_events=17, head_id=17)` | PASS |
| 6.1.6 | step 8 restore into **wiped** volumes, as documented | restored | DRILL-1 (v0.97.0 and `main` of 2026-12-09, PG 15 and 16): stopped on the missing `/app/tls/metrics_token` (issue #5356). **Re-run 2026-12-22 on `main` at `f29b6c1e0b`, PG 15.20 and PG 16.15 (section 6.1a):** `down -v` removed every volume, the documented restore exited 0 with `verify-audit on the restored database: VALID`, `up -d` came up healthy, login with the archive's password and TOTP worked, the secret read back, `Audit chain: VALID` | DRILL-1 **FAIL** (#5356); DRILL-3 **PASS** on PG 15 and 16 |
| 6.1.7 | the workaround now in pilot-install.md step 8 (`up -d` once, stop backend, restore with `--overwrite-existing --replace-existing-data`, `up -d`) | restored, chain valid | `restored from backup archive ... (format v2)`, `verify-audit on the restored database: VALID`; login with the archive's password and TOTP: exit 0; `keyorix audit verify`: `Audit chain: VALID`, 30 chained events, 0 unchained; `keyorix secret get --show-value` returned the value written before the backup; `keyorix doctor`: `6 passed, 1 warning(s), 0 failed` | PASS (with the workaround) |
| 6.1.8 | step 10 upgrade v0.97.0 to the `main` image built on the VM from `server/Dockerfile`, then rollback by restoring the pre-upgrade archive with the v0.97.0 images | upgraded stack healthy; rollback restores | `main` came up healthy on the migrated database; rollback restore: `verify-audit ... VALID`, login, secret value and `Audit chain: VALID` (46 chained events) all read back; `doctor` `6 passed, 1 warning(s), 0 failed` | PASS |

The restore into a stack that was not wiped also needs the archive owned by uid 1001 with mode 0600
(`cp` it, `sudo chown 1001`, `chmod 600`); a stale 1001-owned copy from an earlier run makes a later
`cp` fail and the old archive gets restored, so remove it first.

### 6.1a Restore into wiped volumes, re-run (PG-CONTAINER-DRILL-3, 2026-12-22)

Same e2e VM, own Compose project per PostgreSQL version (`pgcd3v15`, `pgcd3v16`), own ports, nothing of other
sessions touched. Artefacts built from `main` at `f29b6c1e0b`: the server image from `server/Dockerfile`
and the CLI with `go build` on the VM; the web and Caddy images are the pinned ones of `docker-compose.yml`
(web `0.97.0`: the restore does not touch it). Bundled `postgres:15-alpine` (15.20) and, through the
`docker-compose.override.yml` of pilot-install.md step 4, `postgres:16-alpine` (16.15), `ssl_mode: verify-full`,
`audit_durability: strict`, `--profile tls` (via `COMPOSE_PROFILES`). The restore commands are those of
[SELF_HOSTING.md section 5](../SELF_HOSTING.md#5-backup-and-restore), run as written. The CLI was driven
non-interactively (`KEYORIX_PASSWORD_FILE`, `KEYORIX_MFA_CODE`, a TOTP computed from the enrolled secret); the
prompt walk itself is 6.1.3.

| Step | PG 15.20 | PG 16.15 |
|---|---|---|
| install (steps 2-4), `Admin bootstrap complete.` | healthy | healthy |
| MFA enrol and activate, `change-password` (new password differs from `secrets/admin_password`) | done | done |
| `admin validate --posture` | `No deviations found.` | `No deviations found.` |
| secret written and read | read back | read back |
| backup (SELF_HOSTING.md section 5, `exec -T ... cat`) | `82 table(s), 163 row(s), 2 key file(s)`; `verify-audit on the source database: VALID` | same figures; `VALID` |
| `docker compose down -v` | all 6 named volumes of the project removed | same |
| restore (`stop backend`, `chmod 600`, `chown 1001`, `run --rm -v ... admin restore`) | exit 0; `Restored 82 table(s), 163 row(s), 2 key file(s)`; `verify-audit on the restored database: VALID` | same |
| `up -d` | backend healthy in about 10 s | healthy |
| login with MFA (the archive's password and TOTP) | exit 0; `secrets/admin_password` refused (HTTP 401) | exit 0; `secrets/admin_password` refused (HTTP 401) |
| secret read | the value written before the backup, byte for byte | same |
| `keyorix audit verify` | `Audit chain: VALID`, 29 chained events, 0 unchained | `VALID`, 28 chained events, 0 unchained |
| `keyorix doctor` | `6 passed, 1 warning(s), 0 failed` (warning: the Caddy leaf certificate renews soon) | same |

No product code was changed. Left out of this pass: the admin recovery key (step 6), the audit anchor export,
the Helm and kind half (6.5), and a rehearsal of the prompts (6.1.3). The first attempt of the day was
discarded: my driver reused a TOTP code in one window and the CLI refused the login; the stack was removed
and the run repeated from the start.

### 6.2 What the first pass got wrong, written down

- `mfa activate` has a second prompt (`Account password:`); a driver that answered only the code hung.
- The CLI refused a CA file with mode 0664 (`config set ca_file` needs 0600).
- `docker compose pull` fails for an image tag that exists only on the host.
- A `docker compose run` container killed by a closed terminal is not removed by `--rm`; it keeps the
  admin-operation advisory lock and the backend then exits with `an admin operation is running against
  this database` until `docker rm -f` removes it.
- Each is now in pilot-install.md.

### 6.3 Interactive prompts under a real pty (section 5.3, rows run)

A Python `pty.fork` driver on the VM (the VM has no `expect`): it waits for the prompt text, answers from a
0600 file, and records whether the terminal echoed the answer. It shows the screen text with the answers
masked. The CLI and server named in each row are the ones that ran.

| Row | Command, build | Prompt seen | Echo | Result |
|---|---|---|---|---|
| 5.3.1 | `keyorix login`, v0.97.0 | `Password:` | hidden | PASS |
| 5.3.2 | the same, MFA account | `Authenticator code (or an unused recovery code):` | hidden | PASS |
| 5.3.3, 5.3.4 | `mfa enroll`, `mfa activate`, v0.97.0 | `Enter TOTP code from your authenticator app:`, then `Account password:` | **TOTP code echoed**, password hidden | **FAIL on v0.97.0** (known, CLI-PROMPT-ECHO-1); hidden on `main`, see 6.3a |
| 5.3.5 | `mfa stepup`, v0.97.0 | `Enter TOTP or recovery code:` | **echoed** | FAIL on v0.97.0; PASS on `main` (6.3a) |
| 5.3.6 | `change-password`, v0.97.0 | `Current password:`, `New password:`, `Confirm new password:` | hidden | PASS |
| 5.3.7 | `secret create --interactive`, v0.97.0 | `Secret value (hidden):` | hidden | PASS |
| 5.3.8 | `admin audit export-checkpoint-key --passphrase-stdin --output /tmp/k`, `docker compose run`, `main` image | `Master passphrase:` | hidden | PASS |
| 5.3.9 | `admin encryption rotate-kek --confirm --passphrase-stdin --new-passphrase-stdin`, `main` image | `Current master passphrase:`, `New master passphrase:`, `Confirm new master passphrase:` (this order) | hidden | PASS on main |
| 5.3.9b | the same with a different confirmation | the three prompts | hidden | PASS: `Error: the two passphrases do not match; nothing was changed, run the command again`, exit 1 |
| 5.3.9c | the same command on the **v0.97.0** server image | none | n/a | **FAIL (observed once)**: no prompt and no output at all (`docker logs` empty) for the 11 minutes the container was up, until I removed it. Not root-caused; the labels and the confirmation came with #5065, which `main` has. |
| 5.3.10 | `keyorix login` and `admin audit export-checkpoint-key`, prompt left unanswered | `Password:` and `Master passphrase:` | n/a | PASS |

### 6.3a The CLI prompts on a `main` build (E2E-VM-CATCHUP-2, 2027-01-02)

The same kind of driver (Python `pty.fork`, answers from a 0600 file, reads the termios ECHO flag of the
master side at each prompt and checks whether the typed answer appears in the screen text), with a CLI
built from `main` at 17eda78 on the e2e VM, against a native server with a fresh user. A control pair
proves the driver can see an echo: a plain `input()` prompt reads echo on and shows the answer, a
`getpass` prompt reads echo off and does not.

| Row | Command | Prompt seen | Echo flag | Answer on screen | Exit | Result |
|---|---|---|---|---|---|---|
| 5.3.1 | `keyorix login` | `Password:` | off | no | 0 | PASS |
| 5.3.3 | `mfa enroll`, then `mfa activate` | `Enter TOTP code from your authenticator app:`, then `Account password:` | off, off | no, no | 0 | PASS (`enroll` asks nothing, it shows the setup key) |
| 5.3.2 | `keyorix login`, MFA account | `Password:`, then `Authenticator code (or an unused recovery code):` | off, off | no, no | 0 | PASS |
| 5.3.5 | `mfa stepup`, TOTP code | `Enter TOTP or recovery code:` | off | no | 0 | PASS |
| 5.3.5 | `mfa stepup`, recovery code | `Enter TOTP or recovery code:` | off | no | 0 | PASS |
| 5.3.7 | `secret create --interactive` | `Secret value (hidden):`, `Confirm secret value (hidden):` | off, off | no, no | 4 | prompts PASS; the exit is the server's 403, the new user has no create permission |
| 5.3.6 | `change-password` | `Current password:`, `New password:`, `Confirm new password:` | off x3 | no | 0 | PASS |
| 5.3.10 | `keyorix login`, prompt left unanswered | `Password:` on screen before the wait | n/a | n/a | killed by the driver | PASS |

Rows 5.3.8 and 5.3.9 (server-side passphrase prompts) were not repeated here; their results are in 6.3.

The `docker compose run` containers got a terminal because the driver's own pty was passed through; a
cron job has none, which is why the backup lines in pilot-install.md use `exec -T`.

### 6.4 The recovery key and Docker logs

`docker compose stop backend`, then step 6 `docker compose run --rm backend ./keyorix-server admin
recovery-key rotate`, with the PG 16 stack on the default `json-file` log driver.

| Check | Result |
|---|---|
| `rotate` exit code and banner | exit 0, `Recovery key generated` once in the output |
| the key (69 characters) in `docker compose --profile tls logs` of every service | 0 occurrences |
| the key in any file under `/var/lib/docker/containers` (`sudo grep -rlF`) | 0 files |
| the search can find something (a line the backend wrote, `Admin bootstrap complete.`) | 1 file |
| containers left by `run --rm` | none (`docker ps -a --filter name=pgcd16` lists the five service containers only) |
| log driver | `json-file` |

PASS. This covers a terminal-less `run --rm`; `compose exec` against the running backend was not tried.

### 6.5 Helm and kind: J1 to J6 nightly, two replicas run on the VM (HELM-REPLICA-DRILL-1, 2026-12-23)

The first version of this section said nothing of the chart had run, because `kind create cluster` produced no
control plane on the VM. Two things changed that statement.

**J1 to J6 run nightly on GitHub.** The workflow "Kubernetes e2e (nightly)"
(`.github/workflows/k8s-e2e-nightly.yml`) runs `make k8s-e2e` (`scripts/k8s-e2e/run.sh`: J1 bundled-Postgres
install, bootstrap, MFA and CLI round trip; J2 to J6) on `ubuntu-24.04`. Run with all six journeys passing:
[actions/runs/51037483404](https://github.com/keyorixhq/keyorix/actions/runs/51037483404). That run predates journey J7:
`run.sh` now also runs `multi-replica-secret.sh` as J7 (`KEYORIX_K8S_E2E_ONLY=j7` runs it alone), so the
nightly covers the two-replica walk from its next run on. J7 has not yet run in that workflow (pending e2e VM
and the next nightly).

**The VM now creates a kind cluster.** `kind create cluster` (`kindest/node:v1.37.0`, kind v0.33.0) started a
control plane on the VM in this session with no VM setting changed. The earlier failure (four attempts, no
container in `crictl ps -a`) did not reproduce and its cause was not found; the logs of a failing run were not
captured because the first attempt succeeded.

**Two server replicas, `scripts/k8s-e2e/multi-replica-secret.sh` (Secret mode: `server.replicas=2`,
`server.keysSecret`, no keys PVC, bundled PostgreSQL with TLS), cluster and namespace owned by the session:**

| Step | Result |
|---|---|
| `helm install`, two replicas | PASS: both Ready; `key_dir_lock: database`; the keys directory is read-only; no keys PVC; the database's `dek.epoch` equals the key Secret's `keyorix.io/dek-fingerprint` |
| Write through pod 1, read through pod 2 | PASS |
| Rolling restart | PASS: two Ready replicas afterwards |
| Kill one replica (`kubectl delete pod --force --grace-period=0`) during a stream of `secret create` calls | PASS: all 16 acknowledged writes are listed through both replicas; 2 attempts failed and were never acknowledged |
| `helm upgrade` (new image tag, two replicas) during the same stream of writes | PASS: all 31 acknowledged writes listed through both replicas; 23 attempts failed during the roll and were never acknowledged |
| Audit chain (`keyorix audit verify --full` through a replica) | `Audit chain: VALID`, 69 chained events, 0 unchained, checked against a signed in-DB checkpoint |
| DEK rotation with the replicas stopped (`keyorix-server admin encryption rotate` in a maintenance pod inside the cluster, against the bundled PostgreSQL; K8S-DEK-ROTATE-1, 2026-12-30) | **PASS**: DEK fingerprint changed, new immutable Secret `kmrs-keys-2`; a pod started on the old Secret is refused (DEK epoch); after `helm upgrade` both replicas on the new Secret read the secret written before the rotation and one written after it; `admin verify-audit` in the maintenance pod: `Verdict: VALID`. Red proof: the same run with only the rotate command skipped fails at the fingerprint check. Not from the host: see the paragraph below the table ([#5994](https://github.com/keyorixhq/keyorix/issues/5994)). |

Fixes made to the script while getting it to run (all in the script, none in the chart): it addressed a
PostgreSQL pod that does not exist (`-postgresql-0`; the chart's PostgreSQL is a Deployment), so the epoch check
always read an empty value; `helm --wait` returns with one of two replicas Ready (the Deployment allows
`maxUnavailable: 1`), so the script now waits for both; the CLI refuses a group-writable CA file and a
second login inside one 30-second TOTP step, so the script writes the CA with mode 600 and waits for the next
step. The kill and upgrade phases are new.

The 2026-12-23 run used a copy of the script without the rotation step and with step 6 replaced by `keyorix audit
verify --full` through a replica, because both ran on the VM host and could not reach the chart's PostgreSQL.

**Why the host could not connect (#5994, K8S-DEK-ROTATE-1, 2026-12-30, same kind and kubectl versions).** Two
separate causes, neither in the chart's TLS or certificate:

- A NodePort is dropped by the chart's PostgreSQL NetworkPolicy, which admits only the release's server pods
  (kindnet enforces it): from the host the NodePort timed out with the policy in place and connected with it
  removed; an in-cluster pod with the server's labels connected over TLS, one without them timed out.
- `kubectl port-forward` enters the PostgreSQL pod below the policy, and a TLS handshake through it completes
  (`openssl s_client -starttls postgres`, WebSocket and SPDY transports alike). But when the first TLS
  connection closes, kubectl logs `connection reset by peer` from the pod side and ends the whole forward
  (`lost connection to pod`). `psql` with `sslmode=require` ran its query and then killed the forward the same
  way. The admin command opens a short connection first, so every later connection meets a dead forward: TLS
  EOF or "closed the connection while authenticating", as in the issue. With `ssl_mode: disable` (diagnostic
  only, on a throwaway release) the same command passed over four connections. This is kubectl behaviour, not a
  Keyorix defect, and lowering `ssl_mode` is not the answer.

The supported path is the maintenance pod in `docs/multi-replica-keys.md` ("Run the admin command inside the
cluster"): release image, the server's labels, the auth Secret through `KEYORIX_MASTER_PASSWORD_FILE` and
`KEYORIX_DB_PASSWORD_FILE`, a PVC workspace, `ssl_mode: require`, the NetworkPolicy unchanged. The first kind run
of it found that `--passphrase-file` refuses a Secret volume file (a symlink, mode 0440) by design; the runbook and
script now use the `*_FILE` variable as the chart does. The committed script then passed end to end, rows above.
The server image for that run was the server binary built from `main` at `6ce57040b` on the `r5339` image's
Alpine runtime, not a fresh `docker build` of the Dockerfile.

Also seen: the bundled PostgreSQL keeps the image's `host all all 127.0.0.1/32 trust` line, so a connection
through `kubectl port-forward` (which arrives from 127.0.0.1 inside the pod) is accepted without the database
password. Whoever may port-forward or exec into that pod already controls it, so this adds no new access, but
the password is not a second barrier there.

## 7. Re-walk 2026-12-29 on `main` `9115f8a0a`

Session PILOT-PG-WALK-1: the pages of sections 1 to 3 and the runbooks they name, walked again from a
clean directory on `main` at `9115f8a0a` (native `keyorix-server` and `keyorix`, PostgreSQL on loopback,
`sslmode=disable`, no container). What changed since 2.12-2.13 was written: the audit deployment-id
binding (#6065), the segment restart (ADR-134), `restore` of a sealed host's own backup (#5226), the
KEK epoch and `rotate-kek`'s audit key transition, and `admin restore` ending archived credentials.
Every row ran; the database URL came from a file outside the repository.

| # | Step | Result |
|---|---|---|
| R-1 | `generate-secrets`, `init --storage-type postgres`, `encryption init`, `migrate`, `validate --posture`, `recovery-key rotate --recovery-key-file`, start, `/health` | works; `validate --posture` has the one expected `sslmode=disable` deviation |
| R-2 | `system init`, login, MFA enrol and activate, 3 secrets (3 versions of one), user with one-time password, roles, share, machine token read, `audit verify --full` | works; the share needs `project_admin` for the owner (1.12 corrected) |
| R-3 | `admin backup` beside the live server, `export-checkpoint`, `export-checkpoint-key`, offline `verify-audit` (plain, and with anchor and key) | works, VALID |
| R-4 | `admin restore` on a replacement host into a second empty database, offline `verify-audit --anchor`, start, login, read, `audit verify --full` | works, VALID; the restore ended the sessions, the machine credential and the MFA recovery codes (2.12 corrected) |
| R-5 | `scripts/migrate/sqlite-to-pg-check.sh`: SQLite to PostgreSQL by backup and restore, the chain, the old anchor, rollback, the kill -9 legs, and back | works after one script fix (below): `SQLITE -> POSTGRESQL MIGRATION CHECK PASSED` |
| R-6 | key rotation, server stopped: `encryption status`, `validate`, `rotate --dry-run`, `rotate --confirm`, `rotate-kek --confirm`, then `validate`, `verify-audit`, `rotate --dry-run` | works; the new passphrase file must be mode `0600`, as the runbook says |
| R-7 | key-rotation-runbook section 5 on the rotated database: `verify-audit` with the pre-rotation anchor and old key; with the new anchor, new key and `--previous-checkpoint-key-file` | BROKEN with the documented key-mismatch reason; VALID with `old-key signatures checked: 1`, anchor authenticated |
| R-8 | `scripts/drills/restart-chain.sh` on PostgreSQL (plan, wrong plan digest refused, `--confirm --plan`, integrity notice on REST, CLI and gRPC, crash path, `--resume-seal`) | `RESTART-CHAIN DRILL PASSED` |
| R-9 | `scripts/drills/backup-restore.sh` on PostgreSQL (disaster restore on a replacement host, post-backup write absent, archived machine token revoked, chain VALID) | `BACKUP/RESTORE DRILL PASSED` |
| R-10 | `scripts/drills/key-rotation.sh` on PostgreSQL (kill-9 rotations, `rotate-kek`, pre-rotation archive restored with the old passphrase, provider migrations, DEK epoch fence and stale host) | `KEY ROTATION DRILL PASSED` after one script fix (below); the older-admin-binary leg is skipped without `DRILL_OLD_SERVER_BIN` (a v0.96.x binary) |
| R-11 | `scripts/drills/kek-archive.sh` on PostgreSQL (archives before and after `rotate-kek`, refused restores, restore under the new passphrase) | `KEK ARCHIVE DRILL PASSED` after one script fix (below) |

Corrections this walk made to this page: 1.7 (a terminal, or `--recovery-key-file`), 1.12 (the project
roles a share needs), 2.12 (the machine token does not survive a restore). The same restore note was
added to [SELF_HOSTING.md](../SELF_HOSTING.md#5-backup-and-restore). Three drill scripts had drifted from
the product, and each was fixed in its own commit:

- The migration drill asserted that `keys/` was empty after `admin restore --recover`, but `dek.lock` is
  in every install: the check ignores that file now, and still fails on a key file, a staged
  `*.restoring-*` file or the journal.
- `kek-archive.sh` asserted that a refused restore leaves the audit chain unchanged. A refused restore
  records one `admin.restore_refused` event, so the drill now asserts exactly one new event per refusal.
- `key-rotation.sh` step E pinned `dek.rotation_protocol` to 2, but the binary records its current
  protocol. The drill reads the recorded value and derives the older-binary check and the "newer
  protocol" stand-in from it. That stand-in sits in the older-binary leg, which was skipped here, so it
  has not run.

Not run here, and unchanged under "Still pending": the container and kind legs (pending e2e VM), and
the key-rotation older-admin-binary leg (needs a v0.96.x `keyorix-server`).

## Existing drills, run on PostgreSQL in the same session

Run from `scripts/drills/` at `e1248df7f`, one empty database per run, nothing in the scripts changed
(none was broken):

| Drill | Result |
|---|---|
| `backup-restore.sh` (live backup, tampered archive, stale backup refused, restore into a fresh host, anchor, boot) | `BACKUP/RESTORE DRILL PASSED` |
| `key-rotation.sh` (DEK dry run, live refusal, SIGKILL during rotation x6, `rotate-kek`, provider migration, pre-rotation archive) | `KEY ROTATION DRILL PASSED` |
| `kek-archive.sh` (archive before and after `rotate-kek`, `--allow-rollback`) | `KEK ARCHIVE DRILL PASSED` |
| `recover-admin.sh` (j5, with refusals and the confined setup session) | `RECOVER ADMIN DRILL PASSED` |
| `accept-loss.sh` (deleted row, plan, seal, `rotate-kek` carry-over, resume; at that commit step 6 was `SKIP postgres`, no host witness file; superseded by the nine-step run in 5.5) | `ACCEPT-LOSS DRILL PASSED` |

## Pilot-critical test proofs with a PostgreSQL run

Go tests whose earlier proof was SQLite only, now run against a real PostgreSQL server (one database per
package, `-p 1 -parallel 1`, `KEYORIX_TEST_PG_DSN` from the environment). "Both" means the test body runs as a
`sqlite` and a `postgres` subtest. Package-level results are in the PR that added this section.

| Proof | Package | Backends |
|---|---|---|
| Offline admin commands refuse and change nothing while the audit write fails: `TestPerformRecoverAdmin_AuditOutage_GrantsNothing`, `TestRotateRecoveryKey_AuditOutage_StoresNothing`, `TestAdminBackup_AuditOutage_NoArchive`, `TestExportCheckpointKey_AuditOutage_WritesNoFile` | `server/admin` | both |
| `TestBootstrapSystem_AuditOutage_InitializesNothing` | `internal/core` | both |
| Epoch 14 (`groups.scim_managed`): `TestSchemaEpoch_Postgres_Epoch13UpgradesToCurrent_GroupsStayNative` (a recorded epoch-13 database upgrades; a group made before is native), `TestGroupSCIMManaged_UpgradeLeavesEveryGroupNative_Postgres` | `internal/storage` | PostgreSQL |
| Retired service-account tables dropped at upgrade (#2541): `TestLegacyServiceAccountsDrop_PostgresUpgradePaths` (every release snapshot, second run), `TestLegacyServiceAccountsDrop_PostgresRowsRefuse` (rows refuse, nothing changed), `TestLegacyServiceAccountsDrop_PostgresInterrupted` | `internal/storage` | PostgreSQL |
| SCIM group ownership over HTTP (native groups answer like a missing id): `TestSCIM_GroupOwnershipMatrix` | `server/http/handlers` | both |
| SCIM group core operations and the last-admin guards: `TestSCIMGroup*` | `internal/core` | both (the error-typing tests use fault injection and stay SQLite) |
| The audit id floor after a restore: `TestAdminRestore_EmptiedAuditTableWithAnchor_FloorsSequence_Postgres`, `TestRestoredAuditIDFloor_OnlyASignedAnchorMovesTheID` (its edge table now also runs on PostgreSQL), `TestRaisePostgresAuditIDFloor_AnchorRowIDIsTheNextID` | `server/admin` | PostgreSQL / both |
| Storage capacity refusal by a real server (a `NOSUPERUSER` role with a connection limit): `TestCapacityConnector_RealServerRefusal` | `internal/storage` | PostgreSQL |
| Audit lock order and checkpoint atomicity: `TestDirectAppend_PostgresTwoAppendsPerTxDoNotDeadlock`, `TestConcurrency_WithAuditCheckpointLock_MultiInstancePostgres_ExactlyOneRunsAtOnce`, `TestAuditCheckpoint_RowAndHighWaterCommitTogether`, `TestAuditHighWaterCAS_*`, `TestAuditCheckpointLaunder_*_Postgres` | `internal/storage/store`, `internal/core` | PostgreSQL / both |

Not a PostgreSQL proof, although they run beside it: `TestCheckRollbackProtection_OverrideFloorNeverBelowDestination`
and `TestLoadConfigForRestore_ShippedComposeConfigOnWipedVolumes` read no database, and
`TestAuthKeyWriters_RefuseOnInterruptedRestoreJournal` and the #5565 refusal-before-database test
(`TestKeyWriters_RefusedBeforeOpeningTheDatabase`) refuse before any database is opened, so their result does not
depend on the backend.

## Still pending (not proven here)

Proven on the e2e VM since the first version of this page, in section 6: TLS `verify-full` to the bundled
PostgreSQL 15 and 16 with `admin validate --posture` saying `No deviations found.` (6.1.4); the Compose
install, backup, restore, upgrade and rollback (6.1); the interactive prompts (6.3); the recovery key
and Docker logs (6.4).

- Kubernetes variants of backup and restore: **not run** (the DEK rotation now passes, 6.5). J1 to J6 (install, bootstrap, MFA,
  CLI round trip, J2 to J6) pass nightly on GitHub (6.5); on the VM the two-replica walk passed, including the
  DEK rotation in a maintenance pod and `admin verify-audit` (6.5). A container (Compose)
  shape of the rotation was not walked either: only `rotate-kek` ran there (6.3).
- Several replicas: walked natively in 5.1 (two processes, loopback, the key set copied with `cp`) and as two
  Kubernetes replicas in 6.5; a replica on another host and the Compose shape are pending (a second Compose
  backend was not tried).
- SSO: the lost-admin walk for an SSO-shaped account is 5.4; pending is the IdP login itself (the Keycloak
  journey) and PostgreSQL 17.
- The restore into wiped volumes failed as documented on v0.97.0 (6.1.6, issue #5356); it is fixed on `main` and
  passed in containers on 2026-12-22 (6.1a). `rotate-kek` gave no prompt on the v0.97.0 image (6.3, 5.3.9c);
  that is not fixed here.

## Not run, by choice

- A cloud or managed PostgreSQL, PITR and replica lag (section 5 of the audit-chain-break runbook
  names them as evidence sources): no such service in the sandbox.
- No timings or sizes are recorded on this page.
