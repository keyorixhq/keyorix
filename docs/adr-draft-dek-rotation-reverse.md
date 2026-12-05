# ADR-draft (unnumbered, proposed): Reversing a DEK rotation

**Status:** Proposed (2026-12-05, OPS-GAPS-ADR-DEC-1), a decision paper. **Needs Andrei's gate.**
Nothing in it is implemented, and the recommendation is to implement nothing new. Not assigned an
ADR number: `adr-reserve` holds one number per session tag, and this session's (ADR-129) went to
#5016. The coordinator assigns a number on acceptance.
**Date:** 2026-12-05
**Origin:** #4823 (no command reverses a DEK rotation). Pilot gap:
[pilot-runbook-gaps.md](operator/pilot-runbook-gaps.md) row 4b,
[known-limitations.md](operator/known-limitations.md) "No command reverses a DEK rotation".
**Related:** [key-rotation-runbook.md](operator/key-rotation-runbook.md) §2 (preflight backup), §6
(rollback), [j6-key-rotation.md](operator/j6-key-rotation.md),
[multi-replica-keys.md](multi-replica-keys.md), `internal/encryption/INVARIANTS.md`.

## 1. The question

`admin encryption rotate --confirm` replaces the DEK and re-encrypts every DEK-encrypted row in one
transaction. Afterwards the only ways back are to roll forward (rotate again) or to restore the
archive taken before the rotation, losing every write since. Is a reverse needed? Or are "rotate
forward again" plus a verified pre-rotation archive enough? If a command is wanted, under what
safety conditions?

## 2. Facts (main at `708974bcc`, 2026-12-05, read in the code)

- **The old DEK is gone after a committed rotation.** `KeyManager.RotateDEKWithSweep`
  (`internal/encryption/keymanager_rotation.go`) commits the sweep, renames `dek.key.pending` over
  `dek.key`, fsyncs the directory, wipes the old DEK from memory and deletes every
  `dek.key.backup.*` (`deleteBackupFiles`; `TestKeyManager_RotateDEKWithSweep_HappyPath_DeletesBackups`).
  The old DEK then exists only in places the product does not manage: a pre-rotation `admin
  backup` archive (it carries its own wrapped DEK, under the KEK of its time), `*.pre-restore-*`
  files of an earlier restore, a replica that has not received the new key set (which refuses to
  start, or must not be started), or the operator's own copy.
- **Before the commit, every rewritten row is read back and decrypted under the new DEK**; any
  failure commits nothing and the old DEK stays active (runbook §3; pinned in `internal/encryption`
  by `TestRotateDEKWithSweep_PreCommitVerify_UndecryptableRewrapCommitsNothing`). So a committed
  rotation never leaves a row only the old DEK opens.
- **Nothing outside the database is bound to the DEK's value.** The audit-checkpoint and
  evidence-signing keys are KEK-derived (runbook §1); auth-encryption has its own key and rotation;
  archives carry their own wrapped DEK. Searched: `GetDEK()` has no caller outside
  `internal/encryption`.
- **PostgreSQL** records the DEK epoch (`dek.epoch`) and fences writers during a rotation; a replica
  with another DEK is refused (`internal/encryption/dek_epoch.go`).
- **No `backup verify` command exists**; a restore into an empty directory is the check (runbook §4,
  pilot-runbook-gaps row 4c).

## 3. Who would ask for a reverse, and what serves them today

| Situation | What a reverse would have to do | What works today |
|---|---|---|
| The rotation went wrong part way | n/a: nothing committed, the old DEK is still active (runbook §6.1) | Re-run, or nothing |
| The new key set did not reach a replica | n/a: no row is under the wrong key | Copy the key set (runbook §6.2 row 1) |
| The new `dek.key` was overwritten or lost | Decrypt every row under the **new** DEK, which is the thing that is lost. A reverse cannot run | Find the new key set; otherwise restore the pre-rotation archive (runbook §6.2 row 2) |
| Rotated with an older admin binary | Not a key problem: the epoch and manifest are wrong, the data is fine | Runbook §6.2 row 3 |
| The new DEK is suspected exposed | Go to a key that is **not** exposed. The old one is the key that was retired | Rotate forward again |
| "Policy says we must be able to undo a change" | Bring back a retired key | Rotate forward; the restore drill on the pre-rotation archive shows the change was reversible in the only sense that matters (data) |
| Recover data from before the rotation | Read old rows | Restore the archive onto a separate host (as runbook §6.3 documents for `rotate-kek`) |

In every row either the new DEK is available, and a forward rotation reaches a safe state with no
loss, or it is not, and no command that starts from the live database can help. The DEK's value is
not observable from outside, so "the old DEK back" is never itself the goal.

## 4. Options

| | (A) No reverse: roll forward, plus a verified pre-rotation archive | (B) "Rotate forward to the old key": `rotate --target-dek-from <archive>` | (C) Keep the old DEK for a window: `rotate --revert` |
|---|---|---|---|
| What it is | Today's commands. The preflight's archive is restored once into an empty directory before the rotation, so it is known to work | Unwraps the DEK from a pre-rotation archive (old passphrase or provider) and runs a normal sweep with it as the target | `rotate` keeps the previous DEK wrapped in the key directory for N days; `--revert` sweeps back to it |
| Build cost | None in product code; runbook wording (done in this session's docs) | Medium: archive parsing in a key writer, a second KEK source, the epoch, manifest and audit event for an imported key, tests on both backends | Medium: retention, expiry, a new key file the manifest, backup and restore must know |
| Security cost | None | A command that installs DEK material from a file is a key-substitution path: whoever can supply the file chooses the key all data is then written under. It also revives a key that may have been retired because it leaked | The retired key stays on disk for the window, against the reason for most rotations, and against the current design that wipes it on commit |
| Data loss | Restore: every write since the archive. Forward rotation: none | None (the sweep re-encrypts the live rows) | None |
| What it adds over (A) | n/a | The DEK's old value, which nothing needs (§3) | The same, sooner |

## 5. Recommendation: option (A)

Do not build a reverse. A forward rotation already reaches every safe state a reverse could, without
loss, and the one case a reverse is imagined for (the new key is lost) is the case it cannot serve.
(B) and (C) both add a way to put a chosen or retired key under all data, for no situation in §3.

What (A) needs, all of it documentation or process, no product code:

1. **The pre-rotation archive is restored once before the rotation is run**, into an empty
   directory on another path or host, with `rotate --dry-run` there to show its key set opens every
   row. Without that, "restore the archive" is an assumption. (Runbook §2 step 1 makes this part of
   the preflight when this paper is accepted; it is not changed by this draft.)
2. The runbook keeps saying what a restore costs (every write since the archive, revocations
   included) and that rolling forward is the default.
3. Close #4823 as "decided: no reverse", with this paper as the record, and move the
   known-limitations entry to a "by design" statement.

A `backup verify` command would shorten step 1. It is a separate improvement, not part of this
decision; if wanted it gets its own issue.

## 6. If a command is wanted after all: the conditions it must meet

Only for the record, should the gate choose (B). (C) is not recommended under any conditions.

1. Offline, every server stopped, the exclusive lock and the presence lock on PostgreSQL; refuses
   `--force` like `rotate` does on PostgreSQL.
2. The target DEK comes only from an `admin backup` archive whose signed manifest verifies, unwrapped
   with that archive's own KEK source; never from a raw key file or stdin.
3. The archive's DEK must decrypt a sample of the **live** rows that existed when the archive was
   taken (proof it is this deployment's former DEK, not any key).
4. A normal sweep: every row re-encrypted and read back before the commit, the epoch moved in the
   same transaction, `dek.key.pending` rules unchanged, the key-set manifest staged first.
5. The same window rule as any rotation: refused while another rotation's staging files exist, and
   no time-limited mode.
6. An audit event `admin.encryption.rotate` with `target: imported-from-archive`, the archive digest
   and the operator; `admin validate --posture` notes it.
7. Tests, red first, on SQLite and `kpg`: a foreign archive's DEK refused (condition 3); a sweep
   failure leaves the current DEK active; a replica on the pre-import key refused on PostgreSQL;
   crash at every rotation checkpoint hook (`FuzzDEKSweepCrashConsistency` seeds); the audit event
   written.

## 7. Needs coordinator (Andrei's gate)

| # | Question | Recommendation |
|---|---|---|
| Q1 | Is a DEK reverse needed? | No. Option (A): roll forward; restore the pre-rotation archive only when the new key set is lost |
| Q2 | Make "restore the pre-rotation archive once into an empty directory" a required preflight step in the runbook | Yes |
| Q3 | Close #4823 as decided (no reverse) and restate the known-limitations entry as by design | Yes, after Q1 |
| Q4 | Open a separate issue for `admin backup verify` | Optional; not needed for Q1 |
