# What a failed or interrupted restore leaves behind

`keyorix-server admin restore` installs two things that live in different places: the
key-material files (`dek.key`, `kek.salt`, provider files) on the filesystem, and the data
(rows in PostgreSQL, or the SQLite database file). Neither offers a transaction spanning
both, so restore orders its writes so that **the key files and the data change together or
not at all**, and keeps a journal for the one window where a crash could separate them.

This page describes builds that contain the restore journal (changelog: "restore
journal"). Older releases (v0.96.x and earlier) installed the archive's key files
*before* loading the data; for those, see the warning and recovery steps in
[SELF_HOSTING.md §5](../SELF_HOSTING.md).

## The order

1. **Checks.** Archive signature, schema epoch, key-file set, rollback protection. Nothing
   is written. Restore also reads the whole archive file first and refuses it if any entry
   differs from the size and SHA-256 its manifest declares or the gzip checksum over the
   stream fails, so a flipped, truncated or appended byte anywhere in the file (a failing
   USB stick, say) is refused, in the current and the legacy v1 format alike.
   A restore refused here once the archive has been opened (format, an unreadable entry,
   a preflight, the key unwrap, the signature, a newer rotation protocol in the archive,
   rollback protection) appends one `admin.restore_refused` event with the reason class
   and the host to the target's audit chain, if it already has one. A fresh target gets no
   database for it: the refusal is then the stderr line `admin.restore_refused class=...
   host=...: not recorded in the audit chain (...)`, so keep the command's output. The
   checks of the target itself (not empty, populated, newer recorded protocol) record
   nothing; the target stays byte-identical.
2. **Stage.** Each archive key file is written and fsynced next to its target as
   `<path>.restoring-<random>`, and so is the key-set manifest that records them
   (`keyset.manifest.json`: their SHA-256 hashes, one generation past the replaced
   manifest). On SQLite the whole restored database is also built and loaded at
   `<db>.restoring-<timestamp>`, its audit chain is verified and the credentials it carries
   are ended (see "Before install" below). The live files are not touched. Without
   `--overwrite-existing` an existing `keyset.manifest.json` is refused at the checks, like
   an existing key file.
3. **Journal.** Every directory holding a staged file is fsynced, then
   `.keyorix-restore-journal.json` is written next to the SQLite database (SQLite) or next
   to the first key file (PostgreSQL), listing every staged file by absolute path with the
   SHA-256 of its content.
4. **Commit point.**
   - PostgreSQL: one transaction empties the target's tables (`--overwrite-existing`),
     loads the archive, runs the mandatory checks (row counts, dangling references),
     verifies the archive's audit chain and ends the credentials it carries (see "Before
     install" below), resyncs the id sequences and records the journal's token in
     `system_metadata`.
   - SQLite: the journal itself. It is written only once every staged file is complete.
5. **Install.** Every entry is checked first (see "Recovery refuses" below). Then each
   staged file is renamed over its target, the key files first, then the manifest, then
   (SQLite) the database; with `--overwrite-existing` the original is kept
   as `<path>.pre-restore-<timestamp>` (for SQLite also its `-wal` and `-shm`). The journal
   is then rewritten as `"installed": true`.
6. **Finish.** The `admin.restore_completed` audit event (and
   `admin.restore_rollback_override` under `--allow-rollback`), the rollback-protection
   witness, the encryption of any plaintext notification-channel URL a v0.95.x archive
   carried (a failure there keeps the journal, so `--recover` runs it again), then removal of
   the journal. `admin.restore_completed` says whether the archive's credentials were ended;
   `--keep-credentials` and `--forensic-keyless-verify` each add an event of their own
   (`admin.restore_credentials_kept`, `admin.restore_forensic_keyless_verify`). The audit events are
   written before the journal is removed, so a crash between the two makes `--recover`
   write them a second time: the trail can show the same restore twice, never zero times.
   A failed audit write (the audit database is full or unreachable) also keeps the
   journal: the restored data stays committed, the command exits 1 with `the restored data
   is committed, but the restore is not recorded in the audit chain yet`, and the server
   refuses to start. Fix the database, then run `admin restore --recover`: it writes the
   missing events and removes the journal. The same holds for `--recover` itself: its own
   `admin.restore_recovered` event is written before the journal goes, so a failed write
   leaves the journal for the next `--recover`.

## Before install: audit chain and credentials

Both steps run on the loaded rows inside the load (the SQLite staged file, the PostgreSQL
load transaction), before anything is committed or installed.

**Audit chain.** Restore runs the `verify-audit` walk on the archive's audit chain under the
checkpoint key unwrapped from the archive's own key files, and prints
`verify-audit on the restored database: <VERDICT> ... -- checked before install`.

- `BROKEN` is refused: `refusing to restore: the archive's audit chain is BROKEN (...) --
  nothing was installed`, exit 1. The live database and key files stay as they were (a
  populated target gets one `admin.restore_refused` event, class `audit-chain`). Restore an
  earlier archive and investigate this one
  ([audit-chain-break-runbook.md](audit-chain-break-runbook.md)).
- `VALID`, `REPAIRED`, `SEALED` and `RESTARTED` are printed and the restore goes on.
- `INDETERMINATE` for an archive that holds no signed checkpoint at all (a database no keyed
  server ever served) is printed and the restore goes on: it is a property of the archive.
- If the checkpoint key cannot be derived, the restore is refused before the walk. With
  `--forensic-keyless-verify` it walks without the key (checkpoint signatures, retention
  anchors and seal records go unauthenticated), still refuses `BROKEN`, and records
  `admin.restore_forensic_keyless_verify`. The flag covers only that case.

**Credentials.** By default the restore ends every credential the archive carried:

| Ended | How |
|---|---|
| sessions, password-reset rows, MFA challenges, WebAuthn ceremonies, step-up tokens and grants, SSO login states | deleted |
| personal access tokens, machine credentials, service-account tokens | revoked |
| unused MFA recovery codes | marked used |
| setup links not yet used | expired |

Dynamic-secret leases are not touched. Users sign in again (TOTP and WebAuthn enrolments
stay); personal access tokens and machine credentials are issued again. Restore prints the
counts (`Ended the credentials the archive carried: ...`). Without this, a token revoked or a
recovery code used after the backup became valid again, and anyone holding a copy of the
archive held live credentials.

`--keep-credentials` keeps them as the archive had them (a byte-faithful move, for example
SQLite to PostgreSQL with the clients' tokens unchanged) and records
`admin.restore_credentials_kept`.

**Progress.** While the data loads (step 2 on SQLite, step 4 on PostgreSQL) restore prints
a line on stderr at every table boundary and every 10 seconds inside a large table, so a
restore of millions of rows does not look hung:

```
restore progress: table=audit_events (7/80) start rows=0/4800000 elapsed=3m
restore progress: table=audit_events (7/80) loading rows=1250000/4800000 elapsed=4m10s
restore progress: table=audit_events (7/80) done rows=4800000/4800000 elapsed=6m2s
```

Each table prints `start` and `done` (the second number of `(n/N)` is the archive's table
count, 80 on the current schema) and, inside a large table, `loading` every 10 seconds.
The lines carry table names and row counts only. They appear when stderr is a terminal, or
anywhere with `--verbose`; the summary on stdout is unchanged.

## What a failure leaves

| Fails or is killed during | Left behind | What to do |
|---|---|---|
| 1. Checks | nothing | fix the cause, re-run |
| 2. Stage, or a load error (constraint violation, dangling reference, corrupt row) | on an error: nothing; the message ends "nothing was changed". On a `kill -9`/power loss: `*.restoring-*` files beside the live ones (copies of the archive's key material, mode 0600), no journal. | re-run. The next `admin restore` or `admin restore --recover` removes them and prints each one (`Removed a leftover staged file ...`); not under `--force`. |
| 3.-4. Journal written, PostgreSQL transaction not committed | the journal and the staged files; the live key files and rows unchanged | `admin restore --recover` (rolls back) |
| 4.-5. Committed, key files not (all) installed | the journal; the archive's data with some or none of its key files | `admin restore --recover` (rolls forward) |
| 6. Finish, or its audit write fails | the journal (marked installed), if it was not removed yet | fix the audit database if that was the cause, then `admin restore --recover` (finishes; writes the restore's audit events, possibly a second time) |

Failures in step 1 print one `Error:` line, exit 1, and leave nothing but the lock files: the
database's, and with encryption enabled an empty `dek.lock` in the key directory (created with
the directory when missing; it is never removed, as a lock file another process may have open
cannot be). Checked on SQLite with a real archive:

| Cause | Message |
|---|---|
| target database exists and is not empty | `database "<path>" already exists and is not empty -- restore refuses to overwrite it (pass --overwrite-existing if you are certain, ...)` |
| wrong master passphrase | `failed to derive/verify the KEK: failed to initialize key manager: failed to unwrap DEK — wrong passphrase or corrupted key file: GCM open failed: cipher: message authentication failed` |
| `--force` while a server or a key operation holds the key directory | `refusing to restore: another process already holds the DEK lock ... — a live server or an in-progress key operation is using this key directory; stop it or wait for it to finish, then retry` (from `TestAdminRestore_Force_RefusedWhileKeyLockHeld`, not run against a live server) |
| truncated archive | `extract backup archive "<file>": read tar entry "tables/<table>.ndjson": unexpected EOF` (the entry named depends on where it was cut) |

On PostgreSQL the non-empty target is refused with `target Postgres database already has N
table(s) -- restore refuses to overwrite it` (from code, not run here).

While the journal exists, the server refuses to start, and `admin backup` and a new
`admin restore` refuse to run:

```
an interrupted `admin restore` left its journal at <dir>/.keyorix-restore-journal.json: the key files and the database may not match until it is resolved. Stop every server on this data, then run `keyorix-server admin restore --recover` (it finishes the restore if its data was committed, and undoes it otherwise)
```

## `admin restore --recover`

```sh
keyorix-server admin restore --recover --config ./keyorix.yaml
```

Takes the same database lock as restore, reads the journal, then:

- **PostgreSQL, token not in the database:** the load never committed. The staged files
  are deleted, the journal removed: `Rolled back: the restore's data was never committed.`
  The key files and rows are what they were before the restore. An
  `admin.restore_recovered` audit event records it.
- **PostgreSQL, token in the database, or SQLite:** the data is committed. The remaining
  staged files are installed (originals moved aside as above), the restore's audit events
  and witness are written, the journal removed, and `verify-audit` runs:
  `Rolled forward: ...`.
- **The database cannot be reached (PostgreSQL):** nothing is changed; fix the connection
  and run it again. Recovery never guesses the direction.
- **No journal:** `No interrupted restore found`, exit 0, after removing any orphaned
  `*.restoring-*` files of a run killed before its journal was written.

### After a PostgreSQL restore killed during the load

The restore runs the migrations first, as their own committed step, and loads the archive
in a separate transaction after them. A kill in the load (the process killed for lack of
memory, `kill -9`, power loss) therefore leaves the schema in the database even though no
row was committed. `--recover` undoes the restore but does not drop that schema, and a
plain `admin restore` into a database that has tables is refused. Recovery is two commands,
in this order:

```sh
keyorix-server admin restore --recover --config ./keyorix.yaml
keyorix-server admin restore --input ./backup.tar.gz --overwrite-existing --config ./keyorix.yaml
```

1. **`--recover`** takes the database lock, reads the journal and refuses it if it names
   any file that is not this config's own (see "Recovery refuses" below). It then reads the
   restore's token from `system_metadata`. The token is written by the load transaction
   itself, so its absence proves nothing was committed: the staged key files are deleted,
   the journal is removed and it prints `Rolled back: the restore's data was never
   committed.` If the database cannot be reached it changes nothing and says so. It never
   touches the schema, so a plain restore is still refused afterwards
   (`target Postgres database already has N table(s) ... pass --overwrite-existing`).
   While the journal exists, a plain restore is refused earlier, with the message above.
2. **`--overwrite-existing`** skips only the "target is not empty" refusals (tables, key
   files, key-set manifest). It does not skip the data check: a target whose tables hold
   rows (anything outside `system_metadata`, and audit events other than the `admin_cli`
   ones admin commands such as `--recover` write) is refused with `the restore target
   database holds data (tables with rows: ...)` before anything is staged, unless
   `--replace-existing-data` is given too. The schema a rolled-back attempt leaves holds no
   rows, so this recovery does not need it. Everything else runs as for any restore: archive signature,
   schema epoch, key-file set and rollback protection, all before anything is written. The
   load transaction then empties the target's tables, loads the archive, and the key files
   are installed after it commits; any existing key file is kept as
   `<path>.pre-restore-<timestamp>`. Success ends with `verify-audit on the restored
   database: VALID`.

Run `--recover` first: with the journal still present the second command is refused. If
the kill happened after the load committed, `--recover` rolls forward instead (`Rolled
forward: ...`) and the second command is not needed. If a plain `admin restore` is accepted
after `--recover` (the kill came before the migrations), the flag is not needed either.

`--overwrite-existing` empties the target's tables. If the database held rows before the
first attempt, the second command is refused (`the restore target database holds data`)
and the key files, the manifest and the rows stay as they are. Replacing those rows takes
`--replace-existing-data` as well, and on PostgreSQL deletes them: back the database up
first.

Checked against a real `kill -9` and a `SIGTERM` during the load of a large archive into
PostgreSQL by `scripts/migrate/scale-kill-check.sh`: the killed load left the journal and
no rows, `--recover` rolled back, a plain restore was refused naming `--overwrite-existing`,
and the second command restored every table equal to the source with a valid audit chain.

A journal that does not parse is reported, not ignored. Inspect it: it is plain JSON
listing each `path`, its `staged` replacement and the replacement's `sha256`.

Recovery also refuses, and renames nothing, a journal that names a file that is not one
of this config's key files or database, a staged file that is not a `<path>.restoring-*`
name in its target's directory, an entry without a content hash, or a rollback-protection
witness path other than this deployment's own.

### Recovery refuses: a staged file it cannot vouch for

Before the first rename, recovery checks every entry:

- a staged file that still exists must hash to the journal's `sha256`;
- a staged file that is gone counts as installed only if the live file hashes to it.

Anything else is refused with `recovery refuses to roll forward and changed nothing`: the
journal stays and the server keeps refusing to start. The usual cause is power loss on a
filesystem that lost a directory entry, or a file edited by hand. Rolling forward would
pair the restored data with key files from another point in time, which makes secrets
unreadable or encrypts new ones under the wrong key.

To resolve it, stop every server on this data, keep the journal and every `*.restoring-*`
and `*.pre-restore-*` file for inspection (move them out of the data directory), then
restore the archive again with `--overwrite-existing`. On PostgreSQL the committed data is
the archive's, so the same archive is consistent with it again once its keys are
installed. Do not delete the journal and start the server on the files as they are.

## Where the journal is, and who checks it

- **Working directory.** A relative SQLite `database.path` and a relative `dek_path` or
  `salt_path` are both defined against the config file's directory, but key files are opened
  from the working directory. With relative key paths the server (and the `admin encryption`
  commands) started from any other directory is refused, naming the key and the fix (#4249);
  `admin restore` is not, and writes the key files under the directory it runs in, which is
  also where the journal sits on PostgreSQL (next to the first key file). Use absolute paths
  (recommended), or run `admin restore`, `admin restore --recover` and the server from the
  config file's directory.
- **Changing the config between a crash and the restart hides the journal.** It is found
  through the configured database path (SQLite) or the first key file's path (PostgreSQL).
  If those change before `--recover` runs, the server and admin commands look elsewhere
  and start without seeing it. Run `--recover` with the config the restore ran with.
- **PostgreSQL needs key files.** The journal and the rollback-protection witness are kept
  next to the key files, so a PostgreSQL restore refuses a config with no key-material
  files (`no key-material files to anchor the rollback-protection witness against`). This
  predates the journal.
- **Only this host and this binary check it.** The journal is a local file. On
  PostgreSQL, a server on another host using the same database, or a binary from before
  the restore journal (v0.96.x and earlier), does not check it and can start on the
  restored data while this host's key files are not installed yet. Stop every server on
  the database before a restore and keep them stopped until `--recover` has finished.

## Audit chain

- A restore that failed or was rolled back writes no audit event of its own (a rollback by
  `--recover` writes `admin.restore_recovered`). The chain is the one that was live.
- A completed restore leaves the archive's chain plus `admin.restore_completed` (and the
  events of the opt-out flags). The archive's chain was verified before install, so a
  `BROKEN` archive is never installed. `--recover` of a journal written by an older
  binary, which verified only after install, still runs that check after rolling forward.
- Every restore moves the restored `audit_events` id past the archive's retention anchor
  (to its RowID-1 at least), with or without `--allow-rollback`. An archive whose audit
  table a purge emptied holds the anchor but no row; without the floor the restore's own
  events started again at #1, below the anchor, and read `BROKEN`.

## SQLite and PostgreSQL compared

Both use the same journal and recovery. The difference is the commit point: PostgreSQL
commits the data in its own transaction before the files are installed, so its journal can
point either way and the token decides. SQLite's restored database is a staged file
installed with the key files, so once its journal exists everything is ready and recovery
always rolls forward.

Verified by `server/admin/restore_overwrite_atomicity_test.go`: a failing load leaves the
live keys, rows and audit trail unchanged on both backends; a successful in-place restore
replaces both; a real restore process killed at each step boundary (after staging, after
the journal, between moving a live file aside and renaming its replacement in, after each
install, inside the finish step) is resolved by `--recover` as in the table above.
`server/admin/restore_journal_recover_refusal_test.go` covers the refusals: a lost or
altered staged key file, a foreign witness path, and the removal of orphaned staged files.
