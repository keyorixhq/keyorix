# ADR-129: The PostgreSQL audit witness for `admin restore` and `accept-loss`

**Status:** Proposed (2026-12-05, OPS-GAPS-ADR-DEC-1). **Needs Andrei's gate** (option (b) was accepted on 2026-12-06 according to
`docs/operator/known-limitations.md`; this text has not been moved to Accepted). **Implemented on main
(2026-12-08):** the two offline readers this ADR decides, `admin audit accept-loss --anchor-dir`
(#5197) and `admin restore --anchor-dir` (#5201, hardened by #5243 and #5252); the operator-facing
statement is in `docs/operator/known-limitations.md` (#5250). **Also implemented:** the anchor
publication they read, which is ADR-127 step 2 (#5256, merged 2026-12-08, `4d9a2239c`); with
`audit.anchor_publication.dir` unset the directory holds only `export-checkpoint` files the operator wrote. It does not reopen ADR-127's decisions D1-D4 or its Amendment 1; it decides
what ADR-127 leaves open for the two offline readers of a witness, and in which order to build them.

**Correction 2026-12-24 (INFOSEC-DOCS-TRUTH-1), to the status paragraph above (original text kept):**
the first line says "Proposed ... this text has not been moved to Accepted" and the rest says
"Implemented on main". Both are true of the record today: the code is on main, the decision is not
accepted. Moving the status to Accepted is the owner's decision and is not made here; the same
open status question applies to ADR-116, ADR-131, ADR-132 and ADR-127 Amendment 1.
**Date:** 2026-12-05
**Origin:** #5016 (work item 2: "restore/accept-loss reads, step 6 running on PG"). The pilot gap:
[pilot-runbook-gaps.md](operator/pilot-runbook-gaps.md) row 5b, accept-loss drill step 6 is
`SKIP postgres` ([pg-pilot-proof.md](operations/pg-pilot-proof.md) 5.5).
**Related:** [ADR-127](adr-127-published-audit-anchors-rollback-detection.md) (published audit
anchors, Accepted; this ADR is its §5.3 last bullet and §6 step 4 in detail),
[ADR-029](adr-029-audit-log-tamper-evidence.md), [design-b3-backup-v2.md](design-b3-backup-v2.md)
§6.3 (restore rollback protection), [design-audit-reseal-options.md](design-audit-reseal-options.md)
(accept-loss), [audit-chain-break-runbook.md](operator/audit-chain-break-runbook.md) §7 and §8.

## 1. The question

ADR-127 decides where the reference for a whole-trail rollback lives on every backend: immutable
`export-checkpoint` files in an operator-chosen directory, `audit.anchor_publication.dir`, outside
the database's backup and snapshot domain. It says `admin restore` and `accept-loss` "read the
same directory as their witness on both backends" (§5.3) and schedules that as step 4, after the
directory reader (step 1), server publication (step 2) and the server's online read (step 3).

That leaves four things a PostgreSQL operator will meet and the ADR does not settle:

1. **Order.** Step 6 of the accept-loss drill can run on PostgreSQL only once step 4 ships, and step
   4 waits for steps 2 and 3, the largest part of ADR-127.
2. **What the two commands do with the directory**: which anchor counts, what refuses, what is a
   note, and what replaces the SQLite witness's "the acceptance lowers it" step (an append-only
   directory is never lowered).
3. **A deliberate rollback.** `admin restore --allow-rollback` of an older archive leaves the
   directory holding anchors newer than the restored database. Once step 3 ships, every server
   then reads BROKEN at start (ADR-127 §5.3). ADR-127 does not say whether that is intended or
   how the operator gets out of it.
4. **Several replicas** with a local directory each (ADR-127 A1.3 row 2): an admin command runs on
   one host and sees one host's directory.

## 2. Facts (main at `708974bcc`, 2026-12-05, read in the code)

- `accept-loss` reads a witness only through `KeyorixCore.readAuditWitness`
  (`internal/core/audit_seal_accept.go`), whose path `server/admin/audit_accept_loss.go` sets from
  the SQLite database file (`auditverify.WitnessPath(dbPath)`). On PostgreSQL the path is empty and
  the plan has no witness. The same function's caller `auditLossWitness` accepts a witness signed
  under the current seal list, or under the seal list before an unfinished acceptance (a resume),
  and refuses anything else as garbled or a rollback.
- `accept-loss --anchor <file>` already takes one `export-checkpoint` file: it must authenticate
  and cover the lost range, and it counts in "certified before the loss" when it certifies more than
  the database (`PlanAuditLossAcceptance`). `auditLossBeforeHeadNamed` then refuses a plan that does
  not name the certified head as a truncation. So on PostgreSQL **step 6's property is reachable
  today when the operator passes the newest export with `--anchor`** (code reading; not run as a
  drill on PostgreSQL; the first test in §6 pins it). What a witness adds is that the operator
  cannot forget or choose the file: the command reads it unasked.
- `admin restore` compares the archive with `max(witness, destination floor)`
  (`checkRollbackProtection`, `server/admin/restore.go`). On PostgreSQL the witness is
  `<directory of the first key file>/.audit-highwater-witness` (`postgresWitnessAnchorDir`,
  `server/admin/restore_postgres.go`), written only by a restore (`restore_commit.go`,
  `WriteWitnessIfHigher`). Seals order first: an archive under fewer seals than the witness is
  behind whatever its count.
- After `--allow-rollback` the restore writes `admin.restore_rollback_override` into the restored
  chain and leaves the witness where it was (it only ever raises it). On SQLite nothing reads the
  witness at start, so the server starts `VALID` on the older trail.
- No server, admin command or verifier reads a directory of anchors today. `verify-audit
  --anchor-dir` (ADR-127 step 1) does not exist.

## 3. Requirements

1. The witness lives outside the database and outside its backup, snapshot and PITR domain
   (ADR-127 §3, requirement 1). On PostgreSQL there is no database file to sit beside, so the location is the
   operator's choice; the product only refuses an unusable one.
2. `accept-loss` reads it without being asked, and refuses a plan that names less than it certifies,
   on PostgreSQL as on SQLite (the drill's step 6 property).
3. `admin restore` refuses an archive behind it without `--allow-rollback`, on both backends.
4. Neither command ever deletes, rewrites or "lowers" an anchor. Evidence only grows.
5. Fail closed where configured: a configured directory that is missing or unreadable refuses the
   command, naming the path (D2's rule, applied to the admin commands). An anchor that does not
   authenticate under the current key is reported, never trusted and never a refusal on its own
   (ADR-127 §5.4 row 3; a stale-epoch replica must not be able to block a recovery).
   **Note 2026-12-26 (INFOSEC-AUDIT-ANCHOR-1, D1 of FABLE-INFOSEC-AUDIT-1):** one exception. An
   anchor of another key version whose head id is past the archive's newest event makes
   `admin restore` read INDETERMINATE and refuse unless `--allow-rollback`, because the archive may
   be a rollback across a key change. A stale-epoch file at or below the archive's head stays a
   note, so a stale replica still cannot block a recovery; `--allow-rollback` overrides the
   refusal and is recorded (ADR-127 §5.6, note of the same date).
6. Nothing in the audit write path changes (`internal/storage/store`, the flusher).

## 4. Options

| | (A) Keep ADR-127's order | (B) Readers first: step 4 right after step 1 | (C) Interim: make the PostgreSQL key-dir witness a running witness |
|---|---|---|---|
| What it is | `restore` and `accept-loss` read the directory in step 4, after publication (2) and the online read (3) | `restore` and `accept-loss` read the directory as soon as the shared reader of step 1 exists. Until step 2 ships, the operator fills the directory with scheduled `admin audit export-checkpoint --output <dir>/...` runs, today's documented workaround (ADR-127 option (e)) | The server advances `<key dir>/.audit-highwater-witness` on PostgreSQL after every checkpoint, as on SQLite; `accept-loss` reads it |
| Step 6 on PostgreSQL | When steps 1-4 have all merged | When step 1 and this step have merged, with a directory the operator fills | When the wiring ships |
| Cost to build | None now; step 4 as ADR-127 plans it | Small: the step 4 PR moves earlier; it needs only step 1's reader. No code that is later thrown away | Small code, but a second mechanism ADR-127 rejected (its option (a): one overwritten file per host, weak with replicas, one `rm` erases it). It would be removed again when ADR-127 ships, and it changes `wireAuditHighWaterWitness`, which #5005 owns |
| Operator cost | None until ADR-127 ships | A directory and a cron line (`export-checkpoint` after `keyorix audit checkpoint`) per deployment that wants the protection before step 2; nothing for those that do not | None, but a false sense of protection on several replicas and on Kubernetes without a PVC |
| Residual risk until ADR-127 is complete | Whole-trail rollback undetected by `restore` and `accept-loss` on PostgreSQL (today) | Bounded by the cron interval instead of the checkpoint interval; a failing cron job widens it silently (nothing in Keyorix notices before step 2) | T2 of ADR-127 A1.1 in full: deleting or restoring one file erases the evidence |

**Why not (A):** it is the cheapest, but it ties the one pilot-visible drill gap to the largest part
of ADR-127, for no technical reason: the admin commands run with every server stopped and need
none of the server's publication or online read, only the directory reader.
**Why not (C):** it rebuilds the option ADR-127 rejected, in the one function another session owns,
and it would have to be migrated away from.

## 5. Decision (proposed): option (B)

### 5.1 Where the witness lives, and who writes it

- **Location:** the directory ADR-127 names, `audit.anchor_publication.dir`, plus any directory the
  operator passes with a repeatable `--anchor-dir` on `admin restore` and `admin audit
  accept-loss` (the same flag name as `verify-audit`, D3). The configured directory is read
  whether or not the flag is given. On SQLite the sibling `.audit-highwater-witness` stays and
  is read too; on PostgreSQL the restore-time `<key dir>/.audit-highwater-witness` stays and is
  read too. The reference is the newest of all of them under the ordering below.
- **Writers, before ADR-127 step 2:** the operator's scheduled `export-checkpoint` runs. Each run
  must write a new file (`export-checkpoint` already refuses an existing `--output`). After step 2:
  the server holding `WithAuditCheckpointLock`, plus `accept-loss`, `rotate-kek` and
  `migrate-provider` (ADR-127 §5.1, A1.2). `admin restore` writes no anchor: an archive's
  checkpoint is never newer than the directory it is checked against, and a restore that passed
  the check has nothing new to certify until a server checkpoints.
- **Ordering** (the existing `HighWaterOrder`, the same as the restore's): more seals first, then
  the count. An anchor only counts if it authenticates under the checkpoint key the command holds
  (with `--previous-checkpoint-key-file` for older epochs where the command takes it) and its seal
  binding is a prefix of the database's seal list, or exactly the seal list before an unfinished
  acceptance (the resume case of `auditLossWitness`).

**Correction 2026-12-24 (INFOSEC-DOCS-TRUTH-1), to 5.1 and to any text that says a key change
re-signs the witness (original text kept):** the witness file is not rewritten at a key change. It
is compared by count, seal count and head hash, never by signature (`auditWitnessAboveDatabase`,
`internal/core/audit_witness_monotonic.go`, and `internal/core/audit_key_transition.go`), so a
witness written before `rotate-kek` still counts what it certified. The anchors are what is
re-published under the new key (ADR-127 §5.5).

**Correction 2026-12-25 (KEYS-ROTATE-REAL-BOOT-1, #6114), to the correction above:** on SQLite
the key change now mirrors the high-water mark it re-signs under the new key into the host witness
file, as every other mark write does (`resignCarriedHighWater` in
`internal/core/audit_key_transition.go`; the witness path is set in
`internal/encryptionops/audit_transition.go`). Before, the witness kept the old key version and
`verify-audit` with the new key alone read INDETERMINATE. The comparison is unchanged: by count,
seal count and head hash, and a witness that certifies more than the database is left in place.
Proven by `TestRotateKEK_HostWitnessVerifiesUnderNewKeyAlone` (`internal/encryptionops`).

**Correction 2026-12-24 (INFOSEC-DOCS-TRUTH-1), the audit id floor on a rollback restore:** a
restore that rolls the database back with `--allow-rollback` keeps the ids the lost events used
vacant: in the transaction that loads the archive, the audit id is moved past the highest head known
from the host witness, the anchors or the replaced database (`server/admin/restore_audit_id_floor.go`),
so the restore's own events and the server's first writes cannot take an id a certified head used
and `accept-loss` seals exactly the lost range.
`TestRollbackRestore_AnchorHeadIDKeptVacant_AcceptLossSealsExactLoss` and
`TestRollbackRestore_ServerReadsBrokenUntilAcceptLoss` (`server/admin/restore_rollback_accept_loss_test.go`)
pass on SQLite at this commit; their PostgreSQL legs skip without `KEYORIX_TEST_PG_DSN` and were
not run. Open part: with no anchor and no witness no floor is known, so nothing keeps those ids
vacant.

### 5.2 How `accept-loss` reads it

- The newest counting anchor joins "certified before the loss" exactly as a witness does today. If
  its head is gone and the operator did not name it, the plan refuses and says which file
  certifies it (the step 6 property).
- **There is no "lowering".** The SQLite witness is overwritten with the new mark when the seal
  completes; an anchor directory is append-only. After ADR-127 step 2, the acceptance publishes
  its fresh checkpoint, which carries one more seal and so outranks every earlier anchor. Before
  step 2 the plan prints `export a fresh anchor into <dir> now: until you do, the newest anchor
  there is from before this seal` and the command exits 0; verification by seal order already
  treats the older anchors as pre-seal (`crossCheckPreSealAnchor`), so they are not a false alarm.
- An anchor signed under a seal list the database does not hold (more seals, or a different list
  of the same length) refuses the plan as a rollback of the database, as the SQLite witness does
  ([runbook](operator/audit-chain-break-runbook.md) §8).
- The plan lists every directory read, how many files authenticated, how many did not and why
  (another key epoch, does not parse), and the file that set the reference.

### 5.3 How `admin restore` reads it

- `reference = max(SQLite or key-dir witness, newest counting anchor, destination floor)`; an
  archive behind it is refused without `--allow-rollback`, with the anchor's file name in the
  message. Seal order first, unchanged.
- A configured directory that is missing or unreadable refuses the restore (requirement 5). An
  explicit `--anchor-dir` that is missing is an error too. A directory with no counting anchor is
  "nothing to compare" only if the chain of the destination carries no publication marker (ADR-127
  §5.4 row 2, once step 2 writes the marker).

### 5.4 A deliberate rollback (`--allow-rollback`)

The directory keeps its newer anchors; nothing removes them (requirement 4). The consequences,
stated so they are not a surprise:

- Before ADR-127 step 3: the restored server starts and reads `VALID` (as SQLite does today). The
  next `accept-loss` or `admin restore` sees the anchors above the database: `accept-loss` asks for
  the truncation to be named, `restore` refuses an even older archive.
- After step 3: every server reads **BROKEN** at start, "audit trail truncated below the certified
  high-water mark", and checkpoints are refused. This is the intended state, not a defect: the
  events after the archive are gone, and only an audited acceptance may say so. The operator runs
  `accept-loss --first-broken-id <the anchor's head id>`; the anchor measures the loss; the chain
  reads SEALED afterwards.
- Rejected: `--allow-rollback` moving anchors aside, or writing a record the readers honour instead
  of a seal. Either would make a restore flag the way to silence rollback detection, which is
  exactly the attack ADR-127 exists for.

The restore's own `--allow-rollback` warning gains one line: `the anchors in <dir> certify N events
beyond this archive: after the restore, accept the loss with admin audit accept-loss (the chain
reads BROKEN until then once servers read anchors at start)`.

### 5.5 Several replicas

Admin commands run with every replica stopped, on one host. With a shared directory (NFS/RWX, or a
sync job into one place) that host sees every anchor. With a local directory per replica it sees
only its own: the plan and the restore print `anchors read from: <dirs>` and, when the configured
directory is not shared, `copy every replica's anchor directory here and pass each with --anchor-dir
before you confirm`. They do not try to reach other hosts (air-gap fit, ADR-127 §3, requirement 5). An
under-collected set gives a lower reference, never a false refusal: the failure mode is a wider
window, the same as ADR-127 A1.3 row 2.

### 5.6 Fail-closed summary

| Situation | `accept-loss` | `admin restore` |
|---|---|---|
| Configured directory missing or unreadable | Refused, naming the path | Refused, naming the path |
| A `--anchor-dir` given that is missing or unreadable | Refused | Refused |
| Directory readable, no file authenticates under the current key | Plan proceeds; a note lists the files and why none counts | Proceeds against the other references; same note |
| Directory empty, chain carries the publication marker (after step 2) | Refused: anchors were removed | Refused unless `--allow-rollback` |
| Newest anchor certifies a head the plan does not name | Refused, naming the file and the head | n/a |
| Newest anchor under a seal list the database does not hold | Refused as a rollback | Refused without `--allow-rollback` |
| Archive behind the newest anchor | n/a | Refused without `--allow-rollback` |

### 5.7 Interaction with ADR-127

This ADR changes no format, no file name, no config key and no server behaviour of ADR-127. It
moves its step 4 to depend on step 1 only, adds the repeatable `--anchor-dir` to two admin commands,
and states the deliberate-rollback consequence (§5.4) that follows from ADR-127 §5.3. If ADR-127 is
later amended, this ADR follows its reading rules.

## 6. Test plan for the implementation (red first, SQLite and PostgreSQL)

Every test runs on SQLite and on PostgreSQL (`KEYORIX_TEST_PG_DSN`: `kpg` locally, the
`closures-pg` CI job). Red means red on `main` at the time of the PR; PostgreSQL runs use independent
`*gorm.DB` connections where replicas are claimed.

| # | Test | Red on main because |
|---|---|---|
| 0 | `TestAcceptLoss_Postgres_AnchorFlagRefusesUnnamedHead`: metadata rolled back below an exported anchor, tail rows deleted, `--anchor <file>` given, truncation head not named: refused | Characterisation, expected **green** on main; pins the §2 code-reading claim before anything is built |
| 1 | `TestAcceptLoss_AnchorDir_IsTheWitness` (drill step 6 shape, anchors in a configured directory, no `--anchor`) | PostgreSQL: the plan has no witness and seals the gap alone |
| 2 | `TestAcceptLoss_AnchorDir_ConfiguredButMissing_Refused` | the directory is not read |
| 3 | `TestAcceptLoss_AnchorDir_ForeignEpochOnly_NoteNotRefusal` (files signed under a pre-`rotate-kek` key) | no note exists |
| 4 | `TestAcceptLoss_AnchorDir_SealListNotHeld_RefusedAsRollback` | the directory is not read |
| 5 | `TestAcceptLoss_AnchorDirs_TwoReplicaDirsNewestWins` | no flag |
| 6 | `TestAcceptLoss_AnchorDir_NeverWritesOrRemovesFiles` (asserts the directory's file list and bytes before and after plan, refusal and confirm) | guards requirement 4 from the first PR |
| 7 | `TestAdminRestore_Postgres_OlderThanNewestAnchor_Refused` (key-dir witness absent, only the anchor is ahead) | restore reads only the key-dir witness |
| 8 | `TestAdminRestore_AnchorDir_MaxOfAllReferences` (witness, anchor and destination floor each the highest in turn) | the anchor is not a reference |
| 9 | `TestAdminRestore_AllowRollback_LeavesAnchorsAndPrintsAcceptLossHint` | no hint; asserts the directory unchanged |
| 10 | `scripts/drills/accept-loss.sh` step 6: a PostgreSQL leg using the directory; the `SKIP postgres` line and the "no witness file exists" assertion are removed in the same PR | the drill skips |
| 11 (after ADR-127 step 3) | `TestRollbackRestore_ServerReadsBrokenUntilAcceptLoss` (restore `--allow-rollback`, start: BROKEN; `accept-loss` naming the anchor head: SEALED) | needs step 3 |

Each PR updates [known-limitations.md](operator/known-limitations.md),
[pilot-runbook-gaps.md](operator/pilot-runbook-gaps.md) row 5b and
[pg-pilot-proof.md](operations/pg-pilot-proof.md) 5.5 in the same change, so the pilot wording never
claims more than `main` does.

## 7. Needs coordinator (Andrei's gate)

| # | Question | Recommendation |
|---|---|---|
| Q1 | Accept option (B): build the readers (ADR-127 step 4) right after step 1, before publication | Yes |
| Q2 | After `--allow-rollback`, once servers read anchors at start, the chain reads BROKEN until `accept-loss` seals the cut (§5.4), rather than a restore-side record that silences it | Yes: only an audited acceptance may declare events gone |
| Q3 | Admin commands do not fetch other replicas' directories; they print what they read and ask for `--anchor-dir` per replica (§5.5) | Yes |
| Q4 | A configured anchor directory that is missing refuses `admin restore` too (D2 applied to the admin commands), even during a disaster recovery | Yes; the operator can clear the key in the config for that run, which is a visible, deliberate act |
