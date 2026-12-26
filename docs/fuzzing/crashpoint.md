# Crash-point enumeration at the storage layer (CRASHPOINT-1)

`FuzzIOFaultOperations` (FAULT-IO-1) makes a statement or a COMMIT **fail** and watches
how the caller reacts. It never asks the other question: *the process died right after
write k; what does the next boot find?* This harness asks it for every k of an operation,
not for a sample.

Code: `server/faultops/crashpoint_*_test.go` (test-only; no production file is touched).
Run: `go test ./server/faultops -run 'TestCrashpoint_|FuzzCrashpoint' -count=1`
(about 25 s, SQLite file on tmpfs, no network, no PostgreSQL).

## How a cut is made

1. A store is opened through the **production factory** on a SQLite file (WAL,
   `synchronous=FULL`, the same open and migrations a server start runs), a project and
   an admin are bootstrapped, and the operation's setup runs.
2. A recording `gorm.ConnPool` (`cpPool`, `crashpoint_harness_test.go`) is put under the
   store. For every **mutating** statement (`INSERT`, `UPDATE`, `DELETE`, DDL) and every
   `COMMIT` of the operation it logs: sequence number, verb, SHA-256 prefix of the SQL
   text, SHA-256 prefix of the argument list, whether it ran inside a transaction. Never
   the argument bytes: a secret value cannot reach the log.
3. After each such call it copies the database file, its `-wal`, and (for the key
   operations) the key directory, while the writer is still running. That copy is the
   **crash image after call k**: what a process killed at that instant leaves behind.
4. Each image is **reopened**: a new store instance on the copy, through the same
   factory, so SQLite recovers the WAL on its own, a transaction that had not committed
   is rolled back by the engine and not by a model of it, and migrations run as on a
   real next boot. The recovery invariants are then evaluated on that store.
5. The check is **exhaustive over k** (every recorded call is a cut) and judges
   *progress*: how much of the operation survived must never go down as k grows and must
   be complete at k = n. That makes the loop non-vacuous: an image taken at the wrong
   time, or a recorder that lost the tail, fails the progress check.

**Design choice.** The task text asks for a replayer that applies the first k recorded
calls to a fresh store. Re-executing statements cannot reproduce what a crash leaves
(the engine's own rollback and WAL recovery); an image of the live files can, so the
image is the implementation and the call log is the enumeration index. A cut inside a
transaction is, by construction, the state before that transaction (its frames are not
yet committed), so the number of *distinct crash states* is smaller than the number of
calls; identical images are reopened once. Measured on this tree:

| operation | recorded calls | distinct crash states |
|---|---|---|
| audit append (3 events) | 6 | 4 |
| secret version create (create + 2 updates) | 15 | 4 |
| owed-job claim (3 jobs) | 9 | 4 |
| DEK rotation with sweep | 13 | 6 (the rotation protocol row is committed before the pending key file is staged) |

## Operations and their recovery invariants

"Enumerated" = every k is run by this harness. "Elsewhere" = a crash test already exists
at a granularity this harness cannot reach (key files, restore journal); cited, not
repeated.

| Operation | What must be atomic or recoverable | Invariant after recovery | Status |
|---|---|---|---|
| Audit append with chain-head update | The row, its hash links and the chain head commit together (`LogAuditEvent`, `local_audit_chain.go`) | The chain verifies end to end (`VerifyAuditChain`); no committed event is lost | **Enumerated** (`TestCrashpoint_AuditAppend`) |
| Secret version create | Node row, version row, current-version state and the audit row of one `CreateSecret` / `UpdateSecret` (`internal/core/secrets.go`) | Versions are contiguous 1..m; no secret exists with zero versions; version n opens, through the real read path, to exactly the n-th committed value; no version the operation never wrote; chain verifies | **Enumerated** (`TestCrashpoint_SecretVersionCreate`) |
| Job claim (owed audit rows) | `ClaimPendingAuditEvent` and the audit append are one transaction (`appendOwedAudit`, `audit_owed.go`) | Every owed job is *pending xor written exactly once*: neither is a lost job, both or twice is a doubled one; chain verifies | **Enumerated** (`TestCrashpoint_PendingAuditClaim`) |
| DEK epoch change (rotation with sweep) | The sweep's re-encryption, the redo marker and the epoch commit in one transaction; the `dek.key` promotion follows it (`RotateDEKWithSweep`, ADR-010; `INV-ENCRYPTION-sqlite-dek-epoch-at-boot`) | The boot sequence of `server/boot_encryption.go` (key-set reconcile, redo-marker recovery, `Initialize`, epoch guard) accepts the cut; every secret version opens under the key set the cut left; no row is under a DEK the directory does not hold; chain verifies | **Enumerated** (`TestCrashpoint_DEKRotationSweep`) |
| Key rotation and KEK re-wrap | Salt, wrapped DEK and manifest, bracketed by stage and commit (`INV-ENCRYPTION-keyset-manifest-bracketed-writes`) | Boot classifies every state from the manifest hashes and finishes or refuses; the old passphrase opens the set until the DEK rename, the new one after | Elsewhere: `TestRotateKEKCrashPoints_BootClassifiesAndRecovers` (file seams, no SQL statement to cut at) |
| Backup and restore | Restore installs data and key files through a journal; the reader is pinned by a frozen archive (`INV-ADMIN-restore-xver-frozen-fixture-decrypts`, RESTORE-XVER-1) | Restore completes (every recorded version decrypts) or refuses with no half-restored rows; a journal left by a kill makes the server refuse and `--recover` roll forward or back | Elsewhere: `TestAdminRestore_KilledMidInstall_RefusalsAndRecovery`, `TestAdminRestore_Overwrite_KillPoints`, `TestXverRestore_O2_Mutations` |
| Migration step | Fresh-install schema creation is a loop of autocommit statements | The next boot never stays half migrated | Elsewhere: `factory_fresh_install_crash_test.go`; the factory opens and migrates before a recorder can attach, so it is not a cut here |
| Scheduler and named locks (lease claims) | Lease rows are time-bounded, not crash-atomic | A dead holder's lease expires | Not enumerated (time-based, not a write sequence) |

The audit chain is checked in every operation, not only the first.

## Write-ordering relaxation (SQLite)

Applied **only where the backend documents that it permits the loss**. Production commits
on `synchronous=FULL`: SQLite does not permit a committed transaction to vanish on that
setting, and a WAL's frames are checksummed in sequence, so a non-prefix loss ("drop
write 3, keep write 4") is not a state SQLite can produce. Both are therefore **skipped**
for the four enumerated operations, and `TestCrashpoint_RelaxationSkippedWhereSynchronousFull`
guards the *condition* of that skip (the default pool reports `synchronous=2`).

The one documented loss is `storage.database.audit_durability: standard`
(ADR-112 Amendment 7): successful secret-read audits commit on a `synchronous=NORMAL`
connection, so the `-wal` may lose a **suffix of frames** and recovery stops at the last
valid commit frame. `TestCrashpoint_ReadAuditNormalWALSuffix` cuts the log back by 0..all
frames (frame granularity, so cuts land inside transactions), reopens each, and requires:
chain verifies, survivors are a prefix of the commit order, more log never recovers
fewer rows. It fails if the sweep sees fewer than three distinct survivor counts (a
vacuous sweep). `internal/storage/factory_sqlite_wal_sync_crash_test.go` cuts the same
log at the same granularity for the sync-task bound; this one runs the generic
reopen-and-judge path.

## Fuzz target

`FuzzCrashpoint` picks the **operation sequence** (audit append, create secret, update a
secret, drain owed jobs, one DEK rotation; up to 6 steps), the number of owed jobs and
**two cut points**, and judges each reopened cut against a cumulative model of what the
sequence committed (same invariants as above). Seeds come from the exhaustive runs: one
sequence per enumerated operation at an early, a middle and the last cut. Registered in
`scripts/fuzzing/targets.d/server-faultops__FuzzCrashpoint.conf` (1h budget). A world is
built per input (a bootstrapped database is copied from a per-process template, the key
directory is created fresh), so throughput is low: about 0.5 inputs per second with 2
workers on SQLite, measured over 120 s on the shared host. `-short` skips it.

## Proof that the checks can fail

* `TestCrashpoint_RedProof_PlantedNonAtomicStepIsFound`: a test-only step writes A (a
  secret) then B (its first version) as two separate transactions. The enumeration
  flags exactly the window from COMMIT A to COMMIT B (calls 2 and 3) and no other cut;
  `TestCrashpoint_RedProof_SameWritesInTransactionAreClean` shows the same two writes in
  one transaction have no bad cut.
* `TestCrashpoint_InvariantsGoRed_*`: each invariant is run on a recovered copy damaged
  the way it names (a tampered chain row, a duplicated and a deleted owed job, a version
  the operation never wrote, a database swept under a DEK the key directory does not
  hold) and must report it, after a green control on the undamaged image.

## What this does NOT cover

* **PostgreSQL.** No WAL, no `fsync` ordering, no backend crash. `server/pgfault` and
  `scripts/powercut-pg` are where PostgreSQL commit outcomes are tested.
* **Real power loss, torn pages and filesystem reordering.** An image is a byte-exact copy
  of a live writer's files taken between two calls. The kernel page cache is not lost, a
  page is never half written, and the filesystem never reorders; `scripts/powercut` is
  the place for that. The WAL-suffix variant models one specific loss (frames after the
  last synced point) and only for the NORMAL read-audit path.
* **Crash points between two non-database steps.** Key files are imaged with every
  database call, so the window between the sweep COMMIT and the `dek.key` rename is
  covered, but a crash *inside* a key-file rename sequence is not (the internal/encryption
  seam tests own that).
* **Concurrent writers.** Operations run sequentially; a second replica, the detached
  audit flusher racing a cut, or two processes are not modelled.
* **Writes on another pool.** Only the shared request pool is recorded; the NORMAL
  read-audit connection and the lock pools commit unrecorded, but their effect is in the
  next image.
* **Non-prefix loss, restore and migration.** See the table; restore and migration are
  covered by the existing crash tests named there.
* **The meaning of progress.** Progress is a count (events, versions, written jobs, a
  rotated flag). An operation that completes with a *wrong but monotone* result is only
  caught by the per-operation value checks, not by the progress loop.
