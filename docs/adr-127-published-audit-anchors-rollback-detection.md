# ADR-127: Published audit anchors: detecting a whole-trail rollback on PostgreSQL (and SQLite)

**Status:** Accepted (2026-12-03; proposed 2026-12-02, PG-AUDIT-WITNESS-DESIGN-1). Decisions D1-D4
are recorded in "Decisions" below. **Implemented on main (2026-12-08):** step 4 of §6, the offline
readers: `admin audit accept-loss --anchor-dir` (#5197) and `admin restore --anchor-dir` (#5201,
hardened by #5243 and #5252); the operator-facing statement is in `docs/operator/known-limitations.md`
(#5250). **Implemented on main (2026-12-08, #5256, `4d9a2239c`):** steps 1 to 3 of §6, that is `admin
verify-audit --anchor-dir`, publication by the server (`audit.anchor_publication.dir`) and the
server's read at start and on full verification. **Not implemented:** steps 5 and 6 of §6, the
key-change step and Object Lock publication. The section "What `audit verify` proves on PostgreSQL
today" describes the state before #5256 and the deployments that leave publication off. Amendment 1 (2026-12-04,
PROPOSED, needs Andrei's OK) adds the threat model per option, write timing, deployments without
shared storage and the migration of existing PostgreSQL installs; it changes none of D1-D4, and
its write-timing and migration rules (A1.2, A1.4) are part of the unmerged #5256.

**Correction 2026-12-24 (INFOSEC-DOCS-TRUTH-1), to the status paragraph above (original text kept):**
(1) "Not implemented: steps 5 and 6" is stale for step 5. The key-change step is built:
`PublishAuditAnchorAfterKeyChange` (`internal/core/audit_anchor_publication.go`) is called from
`internal/encryptionops/audit_transition.go` after the key transition commits, as §5.5 describes.
Step 6 (Object Lock publication) is still not built. (2) The paragraph contradicts itself on #5256:
it says "Implemented on main (#5256)" and, three lines later, "the unmerged #5256". The
implemented statement is the current one; the "PROPOSED, needs Andrei's OK" status of Amendment 1 is
a decision that stays with the owner and is not changed here.
**Date:** 2026-12-02
**Origin:** #5016 (the audit high-water witness is SQLite only; a whole-trail rollback on PostgreSQL
is undetectable). Andrei's decision of 2026-12-02 on #5005 keeps the witness SQLite only for now and
asks for this design first.
**Related:** [ADR-029](adr-029-audit-log-tamper-evidence.md) (hash chain, checkpoints, high-water
mark), [ADR-116](adr-116-signed-audit-checkpoints.md) (signed checkpoint statements, Proposed, not
implemented), [ADR-109](adr-109-core-depends-on-interfaces.md) (core depends on interfaces),
[design-b3-backup-v2.md](design-b3-backup-v2.md) §6.3 (the witness file),
[audit-chain-break-runbook.md](operator/audit-chain-break-runbook.md) §8, #4992 (a replica on
pre-`rotate-kek` keys), #3648 (key transition record).

## 1. The question

A pilot customer on PostgreSQL will ask what `keyorix audit verify` and `keyorix-server admin
verify-audit` can and cannot prove. The hard case is a **whole-trail rollback**: someone with write
access to the database puts back an older but consistent copy of it (a volume or VM snapshot,
`pg_restore` of an older dump, point-in-time recovery to an earlier time, or a copy of the SQLite
file). The audit rows, the checkpoints, the high-water mark, the verification state and the seal
records then all come from the same earlier moment and agree with each other. The events written
after that moment are gone, and nothing inside the database says they existed.

## 2. Facts (verified on main at `7d12a9b8a`, 2026-12-02)

### 2.1 What exists

- **Inside the database** (both backends): the hash chain, HMAC checkpoints in `audit_checkpoints`,
  the signed high-water mark (`system_metadata` key `audit_checkpoint_highwater`), the signed
  verification state and its in-chain marker event, the seal records of `accept-loss`. All are keyed
  from the KEK (`internal/core/audit_checkpoint.go`).
- **In the server's memory:** the watermark (`bumpWatermark`), the highest certified count this
  process has seen. `SeedAuditWatermark` re-seeds it from the database at start, so it does not
  survive a restart in any form the database does not also hold.
- **On the host, SQLite only:** the witness file `.audit-highwater-witness` next to the database
  file (`internal/auditverify/witness.go`). The server writes it after every high-water advance
  (`advanceAuditHighWater`), wired by `wireAuditHighWaterWitness` (`server/wire_audit.go`) only for
  `storage.type` `local`/`sqlite`.
  - **Its readers are `admin restore` and `admin audit accept-loss` only**
    (`checkRollbackProtection` in `server/admin/restore.go`, `readAuditWitness` in
    `internal/core/audit_seal_accept.go`). Neither the server's `audit verify` nor `admin
    verify-audit` reads it. So on SQLite too, a rollback done by copying the database file back is
    not reported by `audit verify`; the witness makes `admin restore` refuse an older archive and
    lets `accept-loss` measure a cut.
  - On PostgreSQL, `admin restore` already reads and writes a witness at
    `<directory of the first key file>/.audit-highwater-witness` (`postgresWitnessAnchorDir`,
    `server/admin/restore_postgres.go`; written by `restore_commit.go` after a restore), but the
    server never advances it and `accept-loss` does not read it on PostgreSQL
    (`server/admin/audit_accept_loss.go` sets the path for SQLite only). It is a restore-time lower
    bound, not a witness of the running trail.
- **Off the host, manual:** `admin audit export-checkpoint` writes the newest checkpoint as an
  `ExternalAnchorBundle` JSON file (`server/admin/audit_export_checkpoint.go`); `admin verify-audit
  --anchor <file>` authenticates it with the checkpoint key (or its RFC 3161 token with
  `--tsa-roots`) and compares the live chain with it (`crossCheckExternalAnchor`,
  `internal/auditverify/anchor_bundle.go`). Older key epochs authenticate with
  `--previous-checkpoint-key-file`; anchors from before a seal are handled by
  `crossCheckPreSealAnchor`. This works on PostgreSQL (pg-pilot-proof 2.11, 3.12, 4.29).
- **Off the host, scheduled but not checkable:** the compliance evidence pack carries an
  `AuditAnchor` (chained events, head id, head hash; `internal/core/compliance_evidence.go`) and
  evidence delivery can ship it to a directory, a webhook or an S3 Object Lock bucket
  (`internal/config/config_evidence.go`). No verifier reads it, and it is not the signed bundle
  `--anchor` takes.
- **The checkpoint interval** is `audit_checkpoints.schedule`, default 24h
  (`AuditCheckpointsConfig.GetInterval`). A checkpoint certifies only rows that exist when it is
  written.

### 2.2 What is detected today, per scenario

Measured with `internal/auditverify/rollback_proof_test.go` (added by this ADR's PR) and the
existing `internal/auditverify/truncation_proof_test.go` and `TestDifferential_Postgres_TamperedRow`
(`internal/auditverify/postgres_test.go`), on SQLite and on PostgreSQL 16 (kpg,
`KEYORIX_TEST_PG_DSN`) at `7d12a9b8a`; the cells the committed tests do not assert were measured
once with a throwaway test in the same fixture (session report). Columns:

- **Offline**: `admin verify-audit --checkpoint-key-file` (`auditverify.Verify` with the key).
- **Restarted**: a server process started after the change, no memory of before it. `audit verify`
  is `VerifyAuditChainIncremental` (stored state plus a tail check), `--full` is the full
  verification job (`StartAuditFullVerification`).
- **Ran through it**: the server process that was running when the change was made
  (`VerifyAuditChain` on the same core, which holds the in-memory watermark).
- **Anchor**: offline with `--anchor`, an `export-checkpoint` file taken after the cut point.

| Scenario | Offline | Restarted: `audit verify` / `--full` | Ran through it | Anchor |
|---|---|---|---|---|
| An older row edited (`UPDATE ... WHERE id = 5`) | BROKEN (chain walk; no key needed) | `valid` / BROKEN: the plain status reads the stored state until the rolling walk or `--full` reaches the row (pg-pilot-proof 4.17: after a real start, BROKEN) | BROKEN | BROKEN |
| Tail truncation, signed state left in place | BROKEN (high-water mark) | BROKEN / BROKEN | BROKEN | BROKEN |
| Tail truncation plus deletion of the checkpoints, the mark and the state row (`TestTruncationProof_Case5_StateRowAlsoErased_MarkerCatches`) | BROKEN (marker event left in the chain) | BROKEN / BROKEN | BROKEN | BROKEN |
| The same, cut back past the marker event (`TestTruncationProof_Case6_CutBelowMarkerAndAllSignedStateErased_LimitAndAnchor`) | **VALID** | `not_proven` / **VALID** | BROKEN (in-memory watermark) | BROKEN |
| **Whole-database restore of an older consistent snapshot** (`TestRollbackProof_WholeSnapshotRestored_UndetectedOnBox_AnchorCatches`) | **VALID** | **VALID / VALID**, and its next checkpoint certifies the rolled-back chain | BROKEN; its checkpoint refusal is recorded in the database, so restarted servers read BROKEN too (`TestRollbackProof_WholeSnapshotRestored_UnderRunningServer_Detected`) | BROKEN; an anchor exported **before** the snapshot point reads VALID |
| Snapshot restore, then more events than were lost are written and checkpointed (`TestRollbackProof_WholeSnapshotRestoredThenReplayed_AnchorCatchesRewrittenHead`) | **VALID** | **VALID** (the checkpoint succeeds) | as above | BROKEN: ids are reused, the anchor's head row has another hash |
| Older audit rows with the newer checkpoints and `system_metadata` put back (`TestRollbackProof_OlderRowsUnderNewerSignedState_Detected`) | BROKEN | BROKEN (`audit verify`) | BROKEN | BROKEN |

The SQLite results are the same in every cell: none of these verifiers reads the SQLite witness file.

The usual shape of a rollback is "stop the server, restore, start". With several replicas, a
replica that keeps running through the restore and verifies before it is restarted catches it and
records the failure; a restore done with every replica stopped, or followed by a restart of all of
them before their next verification, is not caught. So the honest summary is the bold row: **a
whole-trail rollback is not detected by anything that reads only the database**, on PostgreSQL and,
for `audit verify`, on SQLite too.

## 3. Requirements for a fix

1. The reference must live **outside the database** and outside its backup and restore domain:
   anything restored together with the database proves nothing (the reason the SQLite witness is
   not a tar member of the backup archive).
2. It must work with **several replicas** on one database, with no shared lock outside the
   database and no read-modify-write of a shared file.
3. It must survive **`rotate-kek` / `migrate-provider`**, and a replica on stale keys (#4992) must
   not be able to poison it or turn it into a permanent false alarm.
4. **Fail closed where it is configured**: once an operator turns it on, a missing or unreadable
   reference must not read as "nothing to compare". A write failure must not block audit writes or
   secret operations (audit-before-disclosure is unchanged; the checkpoint path is not the audit
   write path).
5. **Air-gap fit**: no network service required.
6. An **auditor** must be able to use the same artefact without the server.

## 4. Options

| | (a) Witness file written by the server to operator-chosen storage | (b) Signed head published through the checkpoint export, checked by `verify-audit` | (c) Second database or schema with separate credentials | (d) Accept and document |
|---|---|---|---|---|
| What it is | Today's SQLite witness, at a configured path, for every backend: one file, overwritten with the newest signed mark | Every checkpoint is written as one more immutable `export-checkpoint` file into an operator-chosen directory; the verifier and the server read the newest authenticated one | The server also writes the signed mark into another PostgreSQL database under another role | Today's behaviour, stated in the pilot limits |
| Cost to build | Small (wiring exists) | Small to medium: the format, the verifier, key epochs, seals and TSA already exist | Medium: a second connection pool, migrations, health, backups | None |
| Several replicas | Weak: one overwritten file needs read-modify-write across hosts; on a shared mount (NFS, RWX) rename and locking semantics vary; per-host files lag the lock holder | Good: append-only, one file per checkpoint, no comparison at write time; any replica can publish, readers take the newest they can authenticate; a shared mount or a sync job to one place gives the full set | Good: transactional, compare-and-set possible | n/a |
| Deletion by an attacker who can write the store | One `rm` removes all evidence, and absence reads as "no witness yet" | Deleting the newest files falls back to older ones; deleting all of them is caught by a marker (§5.4); a write-once target (Object Lock, optical, WORM) removes the attack | Needs the other role's credentials; the same host holds them in its config | n/a |
| `rotate-kek`, #4992 | The single mark flips to the new key; a stale replica's write can be rejected only by a signature check the writer must do | Each file stays checkable under its own key epoch (offline with `--previous-checkpoint-key-file`); files of another epoch are reported, never trusted, never an alarm | Same as (a) | n/a |
| Air-gap | Good | Best: files on removable or write-once media are the existing documented procedure | Good, but one more database to run | n/a |
| Auditor without the server | No | Yes, today's `verify-audit --anchor` | No | No |
| Operator burden | A path and (for replicas) a shared mount | A directory (or later a bucket) and copying it off-host; the cadence is the checkpoint schedule | A second database, credentials, and a backup policy that must never restore it together with the first | Must run `export-checkpoint` by hand and keep the files |
| Failure modes | Shared-mount races; silent staleness; overwrite loses history | A full or unmounted directory: publication fails, reported, the server keeps serving | Witness database down: checkpoints fail or degrade; restored from the same PITR set it proves nothing | The gap stays |

**Why not (a):** its useful parts (written automatically by the server, read by `admin restore` and
`accept-loss`) are kept in (b). Its shape, one overwritten file, is what makes it weak with replicas
and against deletion, and it gives an auditor nothing.
**Why not (c):** to mean anything the second database must be outside the first's backup, snapshot
and PITR domain, which in practice means another cluster with its own credentials, which the same
host still holds. It adds a hard runtime dependency for a value that a file does as well, and it does
not help an auditor or an air-gapped site.
**Why not (d) alone:** an audit product cannot leave "restore an older snapshot and the trail reads
VALID" as the end state. (d) is the interim, with the manual export procedure, until (b) ships.

## 5. Decision (proposed): option (b), published audit anchors

### 5.1 Publication

- New config key `audit.anchor_publication.dir` (documented in `docs/configuration.d/`). Empty (the
  default) keeps today's behaviour exactly.
- After every checkpoint a server writes (the scheduler tick, `POST /api/v1/audit/checkpoint`, the
  gRPC RPC), after the high-water mark is advanced and after the optional RFC 3161 anchor is stored,
  it writes the checkpoint as an `ExternalAnchorBundle` (the `export-checkpoint` JSON, byte for byte
  the format `verify-audit --anchor` reads today, token included) into that directory.
- One file per checkpoint, never overwritten: name
  `anchor-<chained_events>-<head_id>-<first 12 hex of the signature>.json`, created with `O_EXCL`,
  `fsync` of the file and the directory, mode 0600, directory 0700 if created. An existing file with
  identical bytes is success (a retried publish); with other bytes it is a publication failure.
- The write is done by whoever holds `WithAuditCheckpointLock` for that checkpoint, so it needs no
  coordination of its own. After a silent lock loss two holders publish two distinct files; neither
  lowers anything, because nothing is overwritten.
- `accept-loss` (its fresh checkpoint), `rotate-kek` and `migrate-provider` (§5.5) publish too.
- **ADR-109:** `internal/core` does not import `internal/auditverify`. Publication goes through a
  port (`ports.AuditAnchorPublisher`, one method taking the checkpoint and its seal binding), and
  `server/` wires a file implementation. Tests use a recording fake.
- **Not the audit write path:** nothing changes in `internal/storage/store` or the audit flusher.

### 5.2 Reading: offline

`admin verify-audit --anchor-dir <dir>` (repeatable; the existing `--anchor` stays):

- every `*.json` file is parsed and authenticated with the checkpoint key, each
  `--previous-checkpoint-key-file`, and the RFC 3161 token with `--tsa-roots`;
- the newest authenticated anchor (`HighWaterOrder`: more seals first, then the count) is checked
  with the existing `crossCheckExternalAnchor`; with `--all` every authenticated file is checked;
- the report lists how many files authenticated, how many did not, and under which key epoch the
  newest did. Files that do not authenticate are advisory (they may come from a stale replica) and
  never clear a finding;
- a directory with no file that authenticates gives INDETERMINATE (exit 2), never VALID; a missing
  or unreadable directory is exit 3.

### 5.3 Reading: online (the server)

- At start (`SeedAuditWatermark`) and at the start of every full verification, a server with
  `audit.anchor_publication.dir` set reads the directory and raises its in-memory watermark to the
  newest anchor that authenticates under the **current** key and seal binding. From then on the
  existing machinery applies unchanged: `enforceAuditHighWater` reports the truncation,
  `audit verify` reads BROKEN, the failure is recorded in the verification state, and checkpoints
  are refused (`TestRollbackProof_WholeSnapshotRestored_UnderRunningServer_Detected` is this
  behaviour today, for a server that ran through the rollback).
- `admin restore` and `accept-loss` read the same directory as their witness on both backends
  (the maximum with the SQLite sibling witness where that exists). This replaces the restore-only
  `<key dir>/.audit-highwater-witness` on PostgreSQL, and lets accept-loss drill step 6 run on
  PostgreSQL.

### 5.4 Fail-closed rules

| Situation | Behaviour |
|---|---|
| Directory configured, missing or unreadable at start | The server refuses to start, naming the path (a new row in `docs/operator/startup-refusals-inventory.md`) |
| Directory readable, no anchor in it, but the chain holds the marker event `system.audit_anchor_publication_enabled` | BROKEN: "anchor publication has been on since event #N, and no anchor is present" (the whole directory was removed or replaced) |
| Directory holds anchors, none authenticates under the current key | `not_proven` with the reason (another key epoch, or garbage), never BROKEN; covers a fresh `rotate-kek` before §5.5's re-publication and #4992 |
| A publication write fails | The checkpoint stands, audit writes and secret operations continue. Log line, a counter metric, a `not_proven` line in `audit verify` ("the newest checkpoint was not published since <time>"), and a warning in `admin validate` |
| Anchors newer than the database | BROKEN, by the existing high-water comparison |

The marker event is written once, by the first server that starts with publication configured and
finds no marker in the chain. A rollback to before the marker is still caught, because the directory
then holds anchors newer than the chain.

**Correction 2026-12-24 (INFOSEC-DOCS-TRUTH-1), a row missing from the table above:**

| Situation | Behaviour |
|---|---|
| An anchor authenticates under the current key but names a seal list the database does not hold (a restore from before an accepted loss) | BROKEN, online and offline: "signed under the current checkpoint key and a seal list this database does not hold", and checkpoints are refused. The server keeps running; it does not refuse to start (any text that says it does, including ADR-134, is wrong). |

Evidence: `internal/core/audit_anchor_read.go`, `internal/auditverify/anchor_dir_verify.go`;
`TestRollbackProof_RestoredBeforeSeal_DetectedWithAnchorDir` (`internal/auditverify/rollback_anchor_seal_test.go`)
passes on SQLite at this commit; its PostgreSQL leg skips without `KEYORIX_TEST_PG_DSN` and was not run.

**Note 2026-12-26 (INFOSEC-AUDIT-ANCHOR-1, D2 of FABLE-INFOSEC-AUDIT-1):** the second row above
keyed on the marker event alone, and the marker is an ordinary audit row: a retention purge
removed it, after which an emptied directory read as a fresh install and a rollback of the whole
trail went unnoticed. The fact "publication was on" is now also kept in signed state. A purge
that removes rows signs the marker's id into the retention anchor (`audit_retention_anchor`,
layout v4p: the stored `v4` tag with a twelfth field, signed under its own `retanchor-v4p`
prefix), and later purges and key changes carry it. The row now reads: "no anchor in it, but
the chain holds the marker event, or the authenticated retention anchor carries its id". The same
holds for `admin restore` (the archive's retention anchor, authenticated with the checkpoint key)
and `admin audit accept-loss`. An older binary cannot parse the new value and walks the chain
from genesis, which reads BROKEN after a purge (it fails closed), and its next purge records a
purged chain break that only an ADR-134 segment restart clears: a downgrade past this change after
such a purge is unsupported (upgrade note). Evidence:
`TestAnchorRead_MarkerPurgedThenDirEmptied_Broken` (`internal/auditverify/anchor_publication_fact_test.go`),
`TestPublicationFact_SurvivesLaterPurgesAndKeyChange` (`internal/core/audit_retention_publication_test.go`)
and `TestAdminRestore_ConfiguredAnchorDirEmpty_MarkerPurged_Refused` (`server/admin/`), red on main at
`db4e96917`, green with the change, SQLite and PostgreSQL.

**Note 2026-12-26 (INFOSEC-AUDIT-ANCHOR-1, B4 of FABLE-INFOSEC-AUDIT-1):** the third row above let
anyone who can write into the directory turn the second row's BROKEN into `not_proven`: delete
every authentic anchor and leave one file that does not authenticate (garbage, or an anchor under
an invented key version). Once publication has been on (the second row's evidence, marker or
signed retention anchor), the third row now reads BROKEN, with three exceptions that keep
`not_proven`: a file authenticates under a prefix of the seal list (this deployment's anchor from
before an accepted loss); the seal record itself is untrusted (reported on its own); or a file is
signed under the key version that the completed key transition to the current key replaced (the
transition record authenticates under the current key). The last is the fresh `rotate-kek` window
this row was written for: the start's catch-up re-publishes the newest checkpoint under the new
key, which a BROKEN read would block. The file's key version is only a name in the file, so a
planted file under the replaced version still gets `not_proven`, never valid. Evidence:
`TestAnchorRead_MarkerAndOnlyForeignEpochFile_Broken`, `TestAnchorRead_MarkerAndOnlyGarbageFile_Broken`
(`internal/auditverify/anchor_marker_foreign_file_test.go`, red on main), and
`TestAnchorRead_AfterKeyChange_CatchUpRepublishes_Valid`, `TestAnchorRead_AfterKeyChange_OnlyReplacedKeyAnchors_NotProven`,
`TestAnchorRead_AfterKeyChange_OnlyUnrelatedKeyAnchor_Broken`, `TestAnchorRead_OnlyPreSealAnchor_NotBroken`
(`internal/auditverify/anchor_no_authentic_file_test.go`), SQLite and PostgreSQL.

### 5.5 Key changes and stale replicas

- `rotate-kek` and `migrate-provider` hold the old and the new key. After the key transition
  commits (#3648's record), they publish the newest checkpoint re-signed under the new key, so a
  server on the new key can use the directory straight away. Older files stay checkable offline
  with `--previous-checkpoint-key-file`.
- A replica on pre-rotation keys (#4992) publishes files signed under the old key. A server on the
  new key cannot authenticate them: they are reported as "N anchors from another key epoch" (which
  also surfaces such a replica) and never used. This design does not depend on the fix of #4992
  and does not make it worse. That fix is now on main: a replica on pre-rotation key files is
  refused at start once a KEK rotation has committed
  (`TestKEKEpoch_StaleReplicaRefusedAfterRotateKEK_Postgres`,
  `server/kek_epoch_cross_replica_postgres_test.go`).
- When ADR-116 statements exist, the same files carry the statement and its signatures, and the
  auditor verifies with a pinned public key instead of the HMAC key. The directory, the naming and
  the reading rules do not change.

### 5.6 What this proves, and what it does not

- **Proves:** a rollback of the database to any point before the newest anchor under the same
  checkpoint key still present in the directory, on PostgreSQL and SQLite, online after a restart and offline, also when the server keeps
  writing afterwards (the rewritten head).
- **Does not prove:** events written after the newest published anchor (the checkpoint interval; a
  shorter `audit_checkpoints.schedule` narrows it). A rollback that also rolls back the directory: a
  directory on the same volume snapshot as the database proves nothing, so the operator guide says
  to put it on another volume and to copy it to write-once media or an Object Lock bucket. A host
  administrator who holds the KEK can sign anchors (the key-on-host limit of ADR-116); only copies
  already off the host, and RFC 3161 tokens, bind them.

**Note 2026-12-26 (INFOSEC-AUDIT-ANCHOR-1, D1 of FABLE-INFOSEC-AUDIT-1):** the "Proves" bullet
above said "the newest anchor still present"; it now says "under the same checkpoint key", which is
what was built. An anchor signed under another key version cannot be authenticated by a server or a
restore that holds only the current key, so it proves nothing by itself. What changed is that it can
no longer be ignored when it certifies more than the database:

| Situation | Behaviour |
|---|---|
| Online: the newest anchor of another key version names a head row the database lacks (not removed by a signed retention purge or an accepted loss) or holds with another hash | `not_proven`, naming the file and its key version, also when an anchor under the current key authenticates. Not BROKEN: the file does not authenticate, and anyone who can write into the directory could have planted it. Checkpoints are not refused. |
| `admin restore`: an anchor of another key version certifies a head id past the archive's newest event | INDETERMINATE, a refusal that writes nothing, unless `--allow-rollback`; the override is recorded like any other rollback override, and the warning says to move the file out of the directory (kept as evidence) once the rollback is accounted for. |
| An anchor of another key version that agrees with the database (head row present, same hash), or certifies nothing past the archive | A note, as before; a routine key change stays quiet. |

Limit: the restore compares head ids only, not the archive's row hashes, so an archive rolled back
across a key change and then written past the anchor's head again is not caught at restore; the
servers' online check catches it after the restore (another hash at that id). Evidence:
`internal/core/audit_anchor_foreign.go`; `TestAnchorRead_ForeignEpochAnchor_*`
(`internal/auditverify/anchor_foreign_epoch_test.go`) and
`TestAdminRestore_AnchorDir_ForeignEpochAhead_Indeterminate` (`server/admin/restore_anchor_dir_test.go`),
red on main at `db4e96917`, green with the change, SQLite and PostgreSQL.

## 6. Implementation plan (each step one PR, based on main)

| # | PR | Touches | Test targets (red first where it is a behaviour change) |
|---|---|---|---|
| 0 | This ADR, the characterisation tests, the pilot limits and threat-model notes | `docs/`, `internal/auditverify/rollback_proof_test.go` | the four `TestRollbackProof_*` tests, SQLite and PostgreSQL |
| 1 | `admin verify-audit --anchor-dir` | `server/admin/audit_verify.go`, `internal/auditverify` (directory reader, newest-authenticated selection, report fields) | a directory with a before and an after anchor catches the snapshot rollback (red with `--anchor <before>`, green with the directory); unauthenticated-only directory is INDETERMINATE; mixed key epochs with `--previous-checkpoint-key-file`; anchors before and after a seal; an empty directory (or one with no authenticated anchor) exits 2, an unreadable one exits 3; PostgreSQL leg via kpg |
| 2 | Publication | `internal/core/ports` (new port), `internal/core/audit_checkpoint.go` (call after the high-water advance), a file publisher package wired in `server/`, the config key and its `configuration.d` fragment | one file per checkpoint, `O_EXCL`, identical-bytes retry is success, a failing publisher never fails `WriteAuditCheckpoint`; two cores on one PostgreSQL database publishing into one directory produce distinct files and never overwrite; the marker event is written once; the file verifies with `verify-audit --anchor` |
| 3 | Online read and fail-closed rules | `internal/core` (`SeedAuditWatermark`, full verification), the startup refusal | flip the restarted-server assertions of `TestRollbackProof_WholeSnapshotRestored_UndetectedOnBox_AnchorCatches` into a new test with a directory configured: `audit verify` BROKEN and the checkpoint refused (red on main); every row of §5.4, each on PostgreSQL |
| 4 | `admin restore` and `accept-loss` read the directory | `server/admin/restore*.go`, `server/admin/audit_accept_loss.go`, `scripts/drills/accept-loss.sh` | a PostgreSQL restore of an archive older than the newest anchor is refused without `--allow-rollback`; accept-loss step 6 runs on PostgreSQL (the drill's `SKIP postgres` becomes a leg); the stale comment in `wireAuditHighWaterWitness` is corrected |
| 5 | Key changes | `rotate-kek`, `migrate-provider` | a snapshot rollback right after `rotate-kek` is caught online by the re-published anchor; a stale-epoch file is reported, not trusted, not BROKEN |
| 6 | Optional: publish to the evidence object store with Object Lock | `internal/evidencesink` reuse | upload with retention set; online reading stays directory-only (the server needs no read permission on the bucket) |

Steps 1 and 2 are independent of each other; 3 needs 2; 4 and 5 need 3. Each step's docs change
(the runbook, the pilot limits entry, the configuration fragment) is in the same PR. The audit
write path (`internal/storage/store`, the flusher) is untouched by every step.

Coordination: step 2 calls the port from `internal/core/audit_checkpoint.go`, not from the audit
write path, so it does not conflict with OPT-AUDIT-RT-1's area; check for open PRs on that file
before starting.

## 7. What `audit verify` proves on PostgreSQL today (pilot wording)

> `keyorix audit verify` and `keyorix-server admin verify-audit` detect any change, insertion,
> deletion or reordering of an audit event that is still in the database, and a cut of the newest
> events while any signed checkpoint, high-water mark or verification-state trace of them
> survives. They do **not** detect the restore of the whole database to an earlier, consistent
> point (a snapshot, an older dump, point-in-time recovery) made while no Keyorix server is
> running: afterwards the trail reads VALID and the events written after that point are gone
> without trace in the database. A server that keeps running through such a restore detects it at
> its next verification or checkpoint, before any restart, and records the failure. To detect it after the fact, run `keyorix-server admin audit
> export-checkpoint` on a schedule, keep the files off the host on write-once media, and verify
> with `admin verify-audit --anchor <newest file>`: a rollback to any point before that export is
> reported BROKEN. Events written after the newest export are not covered. SQLite installs are in
> the same position for `audit verify`; their host witness file only makes `admin restore` refuse an
> older archive and lets `accept-loss` measure a cut. Automatic publication and checking of these
> anchors is designed in ADR-127 and not built yet.

## Decisions

Andrei's answer of 2026-12-03 (auto-policy): take the recommendation on all four items. The text
above already matches them; none reverses the Proposed text.

| # | Question | Decision (accepted) |
|---|---|---|
| D1 | Accept option (b) as the design for #5016 | Yes. It reuses the format, verifier, key-epoch and seal handling already proven on PostgreSQL, works with replicas without coordination, and fits air-gap |
| D2 | Start refusal when the configured directory is unreadable (§5.4 row 1) rather than `not_proven` | Refuse. The operator turned it on; a silently unmounted volume must not turn rollback detection off |
| D3 | Flag name `--anchor-dir` (the brief's working name was `--witness`) | `--anchor-dir`: it reads the same files `--anchor` reads |
| D4 | Step 6 (Object Lock publication) in scope for the pilot | No; directory first, then evidence-store reuse when a pilot asks |

## Amendment 1 (2026-12-04, PROPOSED — needs Andrei's OK): threat model, write timing, no shared storage, migration

**Status:** Proposed by AUDIT-PG-WITNESS-ADR-1. It refines option (b); it does not reopen D1-D4. It
answers the questions of the #5016 design brief that the text above leaves implicit. Facts checked
on main at `ccd8cf36c` (2026-12-04).

### A1.1 Threat model

The attacker this ADR is about: **an attacker with DB restore rights**, i.e. someone who can put
an older copy of the Keyorix database back (a DBA, a backup operator, a cloud console user who can
restore a volume snapshot or run point-in-time recovery), and who holds no Keyorix key material and
has no shell on a replica. Two stronger attackers bound the claim:

- **T1, DB restore rights only** (the case above).
- **T2, T1 plus write access to wherever the reference lives** (the same storage admin, or the
  reference sits in the same snapshot domain as the database).
- **T3, root on a Keyorix replica**: holds the KEK, so can sign checkpoints, marks and anchors
  (ADR-116's key-on-host limit). No option below stops T3 for events that have not yet left the
  host; only copies already off the host, and RFC 3161 tokens, bind T3.

Residual risk per option (what a whole-trail rollback still gets past):

| Option | Where the reference lives | Residual against T1 | Residual against T2 | Residual against T3 |
|---|---|---|---|---|
| (a) Witness file on a shared volume (NFS, RWX), one file overwritten in place | Outside the database, on a mount every replica sees | Events after the last mark advance (one checkpoint interval). Plus: a replica that loses a rename race or reads a stale NFS cache can leave a lower mark in place (the read-modify-write problem of §4) | **Total**: one `rm`, or a restore of that volume, and absence reads as "no witness yet" | Total |
| (b) Published anchors in an operator directory (this ADR) | One immutable file per checkpoint, on a volume outside the database's snapshot domain | Events after the newest published anchor (one checkpoint interval, `audit_checkpoints.schedule`) | Rolling back the database and the directory to the same point is not detected online. Deleting only the newest files falls back to older ones (a wider window, not a miss). Deleting all of them is BROKEN (marker event, §5.4) unless the database is also rolled back to before the marker | Total for anchors still only on the host; anchors already copied off the host and RFC 3161 tokens still bind |
| (b+) As (b), plus a copy to a write-once sink the operator already runs (an S3 Object Lock bucket through `internal/evidencesink`, `lock_mode: compliance`; optical or tape) | The directory and a WORM copy | As (b) | Only the window between the newest anchor and its WORM upload: a WORM copy cannot be removed or rolled back within its retention | Anchors already uploaded bind; newer ones T3 can forge |
| (c) Second PostgreSQL database or schema with separate credentials | Another database | **Another schema or database on the same cluster: total** (a cluster snapshot or PITR restores both together). Another cluster: as (b) | Total if the second cluster is restored too. Its credentials are in the Keyorix config on every replica, so whoever holds a replica's config holds both | Total |
| (e) External signed checkpoint the operator exports on a schedule (`admin audit export-checkpoint` from cron, files taken off the host): today's documented workaround | Wherever the operator's job puts the files | Events after the newest export (the cron interval, independent of the checkpoint interval). A missed or failing job widens it silently: nothing in Keyorix notices | As (b) while the files stay on the host; as (b+) once they are on WORM | As (b) |
| (d) Nothing (today, the default) | — | Total for a rollback made with every server stopped | Total | Total |

**Why (b) stays the choice (D1):** it is the only option whose residual against T1 is bounded by a
setting Keyorix controls (the checkpoint interval) and whose failures are visible in Keyorix
(§5.4); its T2 residual shrinks to an upload window by adding (b+) without changing the format.
(e) has (b)'s format and verifier but neither publication nor an online read: it is (b) without the
server's half, and stays the documented interim. (c) is either useless (same cluster) or (b) with a
database where a directory would do.

### A1.2 Who writes, when, and what if the write fails

- **Writer:** the server process that holds `WithAuditCheckpointLock` for the checkpoint
  (`internal/storage/store/local_audit_checkpoint_lock.go`: a process mutex, plus
  `pg_advisory_lock` on PostgreSQL). That lock already makes one writer per checkpoint across
  replicas; publication adds no lock and no sole-writer role of its own.
- **When:** after the checkpoint row is committed **and** after `advanceAuditHighWater`'s
  compare-and-set has stored the mark (`internal/core/audit_checkpoint.go`), still inside the lock,
  at the point where the SQLite witness file is written today. **Not in the same transaction**: a
  file system write cannot join a database transaction, and publishing before the commit would
  leave an anchor for a checkpoint that rolled back, which every later verification reads as a
  truncation (a false BROKEN nobody can clear). Publishing after the commit has the opposite
  failure, a checkpoint without its anchor, which only widens the window.
- **Catch-up at start (added by this amendment):** after `SeedAuditWatermark`, a server with the
  directory configured publishes the newest stored checkpoint when no file of that name exists (the
  `O_EXCL` identical-bytes rule of §5.1 makes this idempotent across replicas). It closes the crash
  gap between commit and publication, and coverage starts when publication is turned on rather than
  at the next scheduled checkpoint (up to 24 h later by default).
- **The write fails** (full disk, a volume unmounted after the start, permissions): the checkpoint
  stands, and **audit writes and secret operations are not refused**. Refusing audit writes would
  make a full or unmounted volume an outage of every audited read (audit before disclosure), and
  would let anyone who can fill that volume deny service. The named behaviour: online `audit
  verify` reports `not_proven` ("the newest checkpoint was not published since <time>"); offline
  `verify-audit --anchor-dir` reports INDETERMINATE (exit 2) when no anchor authenticates;
  `admin validate` warns; a counter metric counts failures. Fail closed applies to **reading**
  (D2: a configured directory that is missing or unreadable at start refuses the start), not to
  writing.

### A1.3 Several replicas, and operators without shared storage

With one shared directory (an NFS/RWX mount, or a sync job into one place) every anchor lands in
one set and any replica reads the newest. Without one, each replica publishes into its own local
directory only the checkpoints it wrote under the lock:

| Deployment | What is detected | Residual |
|---|---|---|
| One host, the directory on another volume than the database | As (b) | A snapshot of the whole host (both volumes together) rolls both back: T2. Put the directory on a volume the database's snapshot policy does not include, and copy it off the host |
| Several replicas, a local directory each, no shared mount | Online: each replica catches a rollback to before the newest anchor **in its own directory**. Offline: an auditor who collects every replica's directory into `--anchor-dir` gets the full set | A rollback to a point between one replica's newest anchor and another's is caught only by the replica holding the newer one, at its next start or full verification. A replica whose directory holds no anchor yet (it never won the lock) reads `not_proven` until it does. No false BROKEN: anchors are never compared across replicas at write time |
| Kubernetes with `emptyDir` or a pod-local path | Nothing durable: the directory goes with the pod, and D2's start refusal does not fire, because an empty readable directory is valid until the marker exists | Total after a pod restart. The Helm chart must take a PVC for this path (or refuse `emptyDir`); until then the operator guide says so |
| No directory configured | Today's behaviour (§2.2, bold row) | Total for a rollback made with every server stopped; (e) is the only defence |

The last row is the documented residual risk for an operator without any storage outside the
database: **a whole-trail rollback made while no Keyorix server runs is not detected**, and the
mitigations are to restrict who can restore the database and to run (e).

### A1.4 Migration of existing PostgreSQL installs

- **Upgrade without the key set:** nothing changes: no marker event, no file. `admin validate
  --posture` gains one informational line on PostgreSQL ("audit anchor publication is off: a
  whole-trail rollback is not detected", linking the known-limitations entry). It is not a
  deviation and not a start refusal: turning publication on needs a location only the operator
  can choose.
- **Turning it on:** set `audit.anchor_publication.dir` on every replica in one rolling restart.
  The first server that starts with it writes the marker event and the catch-up anchor (A1.2). A
  replica not yet restarted publishes nothing when it wins the lock: a gap in the directory, not a
  false alarm. Coverage starts at enablement: a rollback made **before** it is not detectable by any
  later anchor.
- **The existing restore-time witness** at `<key dir>/.audit-highwater-witness`
  (`postgresWitnessAnchorDir`, `server/admin/restore_postgres.go`) stays where it is and is read
  alongside the directory (the maximum, §5.3); no file is moved or deleted.
- **Turning it off later:** the key joins `config.TrackedSettings`
  (`internal/config/insecure_settings_registry.go`), so the start-to-start settings diff records
  the change in the chain. With the key removed and the marker in the chain, a start does not read
  BROKEN (the server no longer reads anchors); the audited settings change is the trace, and the
  files stay valid for `verify-audit --anchor-dir`.
- **Downgrade** to a binary without publication: it neither publishes nor reads; files and marker
  stay, and `--anchor-dir` from a newer binary still verifies the trail offline.

### A1.5 Implementation plan: the tests each step adds

The PR split of §6 stands. Each behaviour change is red first on main, and every test runs on
SQLite and on PostgreSQL (`KEYORIX_TEST_PG_DSN`: kpg locally, the `closures-pg` CI job), using the
`onEachBackend` fixture of `internal/auditverify/rollback_proof_test.go` where it fits.

| §6 step | Tests this amendment adds (on top of §6's list) |
|---|---|
| 1 `--anchor-dir` | `TestAnchorDir_SnapshotRollback_Broken` (red with `--anchor <before>`, green with a directory holding the after-anchor); `TestAnchorDir_PerReplicaDirsMerged` (two directories, the newest wins); `TestAnchorDir_OnlyForeignEpoch_Indeterminate` (exit 2) |
| 2 publication | `TestAnchorPublish_AfterCommitOnly` (a fault-injected commit failure leaves no file); `TestAnchorPublish_FailureNeverFailsCheckpoint` (asserts the stored checkpoint and an audit write after it, not a return value); `TestAnchorPublish_TwoCoresOnePGDatabase_DistinctFiles` (PostgreSQL: two independent `*gorm.DB`, not one shared storage); `TestAnchorPublish_StartCatchUp_Idempotent`; `TestAnchorPublication_SettingTracked` |
| 3 online read | `TestRollbackProof_WholeSnapshotRestored_DetectedWithAnchorDir` (the restarted-server cells of §2.2's bold row flip to BROKEN; red on main); `TestAnchorRead_UnreadableDirRefusesStart`; `TestAnchorRead_MarkerWithoutAnchors_Broken`; `TestAnchorRead_PublishStale_NotProven` |
| 4 restore, accept-loss | `TestAdminRestore_Postgres_OlderThanNewestAnchor_Refused`; `TestAcceptLoss_Postgres_AnchorDirIsTheWitness`; `scripts/drills/accept-loss.sh` step 6 gets a PostgreSQL leg (its `SKIP postgres` line and the "no witness file exists" assertion go in the same PR) |
| 5 key changes | `TestRotateKEK_RepublishesUnderNewKey_RollbackCaughtOnline`; `TestAnchorRead_StaleReplicaEpoch_ReportedNotBroken` (the #4992 shape) |
| Helm (with step 2 or after it) | the chart refuses `emptyDir` for the anchor directory, or its docs state A1.3 row 3 plainly |

Each step's PR also updates `docs/operator/known-limitations.md` ("PostgreSQL has no audit
high-water witness"), threat-model row AUDIT-11 and `docs/operations/pg-pilot-proof.md` 5.5, so the
pilot wording never claims more than `main` does. #5016 stays open until step 4 has merged.
