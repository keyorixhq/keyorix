# Persistence oracle: faults at every write step, then reopen

`internal/fuzzutil/persist` checks multi-step operations for crash consistency.
It runs an operation against a real on-disk SQLite file opened by the production
storage factory (WAL mode, migrations), injects a fault at each storage call in
turn, reopens the file the way the next boot would and checks invariants. It is
test-only (`TestPersistImportedOnlyFromTests`).

## How a run works

1. **Base file.** First boot: open a fresh file, record the schema, run every
   target's `Setup` (bootstrap admin, project, secret, user, sessions), close.
2. **Reference states.** `state[0]` is the base. `state[j]` is the state after
   the first `j` operations ran unfaulted and the store closed cleanly. The run
   that produces `state[j]` also records the storage call log, which becomes
   the list of fault points.
3. **Fault points.** Every recorded call is armed once per kind, each on a
   fresh copy of the base file, through `faultstorage.FaultyStorage`:
   - **Error**: the k-th call returns `persist.ErrInjected` without effect, and
     the operation runs its own error path.
   - **Crash**: when the k-th call is reached, the `OnFire` hook copies the
     database files (main, `-wal`, `-journal`; not `-shm`). That copy is what a
     process killed at that instant leaves. The call then panics. `protect`
     recovers the panic, as the HTTP and gRPC recovery middleware do, so the
     same run also shows what a surviving process commits.
4. **Settle.** Every `KnownOpen` row must have matched at least one violation,
   or the run fails (a fixed issue must drop its row).

A target that reaches no reference state change fails outright: if before and
after look the same, every check passes vacuously.

## Invariants (the violation names)

Each reopen, whether of the live file or of a crash image, is checked for:

| Name | Rule |
|---|---|
| `opens` | The file opens with the production factory. |
| `schema-fixed-point` | The reopened schema (`sqlite_master`) equals the schema the first boot left. Migrations must not change it on a later boot. |
| `recovers` | `Config.Recover` succeeds. The core wiring runs the owed-audit backfill here, as the server's `audit_owed_backfill` scheduler would. |
| `verify` | `Config.Verify` passes. The core wiring checks the audit hash chain. |

Each fault point is also checked for:

| Name | Rule |
|---|---|
| `atomicity` | A reported failure leaves exactly the before state. |
| `failure-reported-after-commit` | A reported failure must not leave the whole after state, because a caller's retry would repeat the operation. |
| `ack-durable` | A reported success leaves the after state. The crash image taken right after an unfaulted operation returns must equal the after state. |
| `crash-atomicity` | A crash image is the before state or the after state, never anything in between. |
| `unrelated-failure` | Only the operation that owns the armed call may fail. |

A target's `Snapshot` decides what "state" means. Secret values are compared
through decryption (a hash of the plaintext), so a key and its ciphertext that
fall out of step show up as a different state. The core wiring adds an audit
`event_type` histogram to every snapshot.

## Wired operations (core over on-disk SQLite)

`create-project`, `create-secret`, `delete-secret`, `update-secret`,
`request-access`, `revoke-sessions`. Each operation's storage calls are
enumerated at run time, so the point count follows the code. The test logs it
per target.

`TestPersistOracle` runs all of them (skipped under `-short`).
`FuzzPersistSequence` picks a sequence of one to three operations and one fault
point from the input (`persist.Decode`). It is listed in
`scripts/fuzzing/targets.d/`.

## Contracts the oracle models (not violations)

- **Default-environment seeding** in `CreateProject` is non-fatal by contract.
  The project snapshot counts the environments as complete either when all the
  defaults exist or when a `project.environment_seed_failed` audit records the
  shortfall. That event type is left out of the histogram.
- **Access-request notification** is best-effort. A failed notify is recorded
  as `notification.failed`, which is left out of the histogram.
- **Session revocation** owes its audit through `pending_audit_events`, so the
  owed-audit backfill runs in `Config.Recover` before any comparison.
- **Secret reads** in core write nothing (read auditing sits above core), so a
  read has no state for this oracle to compare. It is not wired.

## Fault model and its limits

- The crash image models a **process kill**, not a power loss. Pages written but
  not fsynced are still in the OS cache and get copied. Torn writes and lost
  unsynced pages are out of scope.
- One fault per run. The run stops at the first operation that fails.
- Calls are counted at the `storage.Storage` boundary. A crash inside a single
  storage call (between two SQL statements of one method) is not a point. Such a
  method is atomic only if it uses a transaction, and this oracle does not check
  that.
- **Postgres** is not a one-line switch. Crash images are file copies, and the
  driver reopens a file. A Postgres variant needs a reset and snapshot mechanism
  per point (template databases, or `pg_dump` at the hook), plus a
  kill-the-connection model in place of the file copy.

## Not yet wired

- Backup and restore. These need a file-level hook around the backup writer, not
  a storage call.
- Key rotation and re-encryption sweeps, role grants, SSO account linking, and
  multi-operation fuzz sequences on Postgres.
- Crash images taken *after* a call's effect but before it returns. Only the
  before-call image exists today.

## Adding an operation

Add a `persist.Target` to `ops_test.go` with `Setup` (fixtures go in the
`Fixture` map), `Run` and `Snapshot`. The `Snapshot` must show the operation's
whole effect; the non-vacuity check fails a target whose effect is invisible. A
known open defect goes in `knownOpen` with its issue number. The run fails once
the row no longer matches.
