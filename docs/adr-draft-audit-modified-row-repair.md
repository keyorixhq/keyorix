# ADR-draft (unnumbered, proposed): Continuing the audit chain after a proven modified row

**Status:** Proposed (2026-12-05, OPS-GAPS-ADR-DEC-1). **Needs Andrei's gate.** **Implemented on main
(2026-12-08), ahead of the gate:** the option (B) command `keyorix-server admin audit repair-row`
(#5203) and its drill `scripts/drills/repair-row.sh`; this paper's decision is still open, so
the command's behaviour can change with it. Not assigned an ADR number: `adr-reserve` holds one number per session tag, and this
session's (ADR-129) went to #5016. The coordinator assigns a number on acceptance.
**Date:** 2026-12-05
**Origin:** #4824 (`admin audit accept-loss` refuses a modified row: "that is a modified row, not a
lost one"). Pilot gap: [pilot-runbook-gaps.md](operator/pilot-runbook-gaps.md) row 5c,
[known-limitations.md](operator/known-limitations.md) "No marked chain-segment restart after a
verified break".
**Related:** [design-audit-reseal-options.md](design-audit-reseal-options.md) (accept-loss, option A
decided 2026-10-23), [design/recovery-options.md](design/recovery-options.md) (the eight seal
constraints), [ADR-029](adr-029-audit-log-tamper-evidence.md),
[ADR-127](adr-127-published-audit-anchors-rollback-detection.md),
[ADR-129](adr-129-postgres-audit-witness-restore-accept-loss.md),
[audit-chain-break-runbook.md](operator/audit-chain-break-runbook.md) §7 and §8.

## 1. The question

A row of `audit_events` was changed after it was written (`UPDATE audit_events SET description=...
WHERE id=18`, or a rewrite with a recomputed hash). Every verifier reads BROKEN at #18, and since a
standing break refuses every checkpoint, **nothing written after it is notarised again**: new
tampering after the break is not caught by a checkpoint. The operator's only ways forward are to
restore an archive from before the change (losing every write since) or to keep running on the
broken chain ([runbook](operator/audit-chain-break-runbook.md) §7, options 1 and 2).

May an operator seal a proven modification and continue? With what evidence and authority, what do
the verifiers print afterwards, and what must never become possible?

## 2. Facts (main at `708974bcc`, 2026-12-05)

- `accept-loss` (`internal/core/audit_seal_accept.go`) seals only rows that are **gone**: a gap or a
  tail truncation a signed artifact proves. It refuses a modified row in four shapes ([runbook](operator/audit-chain-break-runbook.md)
  §7 option 3): a resume row that does not recompute; a break with no id missing; a certification
  signed while the rows existed that still counts every row; a row whose hash differs from what any
  signed artifact certified. Pinned by `TestAcceptLoss_ModifiedRow_RefusedAndStaysBroken`
  (`server/admin`).
- The seal machinery is reusable as it stands: a chained, MAC'd record list
  (`auditSeal` in `internal/core/audit_seal.go`: `seq`, `prev`, operator, OS user, reason, evidence
  digest, what was accepted, `unpinned`), one in-chain event, a fresh checkpoint bound to the seal
  list, the verification state's accepted list, the `--resume-seal <digest>` rule, carry-over through
  `rotate-kek`/`migrate-provider`, and the independent verifier's reading of it
  (`internal/auditverify/seal.go`, which rejects any record whose `v` is not 1).
- Verdicts: `VALID` 0, `BROKEN` 1, `INDETERMINATE` 2, `SEALED` 4 (`internal/auditverify/verify.go`).
  `SEALED` is documented as "a loss of audit events was accepted ... the chain is not whole": every
  remaining row is authentic, some are gone.
- The entry hash is unkeyed. A row's **certified hash** is proven only where a signed artifact (a
  checkpoint, the high-water mark, the verification state, the retention anchor, an earlier seal, an
  `export-checkpoint` anchor, a signed backup manifest's high-water) certifies a head at or after the
  row and the walk from the next row to that head recomputes: the next row's `prev_hash` then fixes
  the row's original hash.
- `admin recovery-key` is a second secret, separate from the master passphrase, already required by
  `recover-admin` and `reset-mfa` (read from stdin only, `--recovery-key -`).

## 3. What must never be possible

1. **A tampered chain read as VALID again**, by any verifier, after any number of full
   verifications, on either backend, in the compliance posture or the evidence pack.
2. **Forged content presented as genuine.** After the decision, no view (`audit logs`, the API,
   the web UI, `audit export`, the evidence pack, SIEM delivery) shows the modified bytes as the
   event that happened.
3. **Accepting an unproven modification**: a row whose original hash no signed artifact certifies.
   Without a pin, "row 18 was modified" cannot be told from "rows 18 to 40 were rewritten and
   rehashed" (constraint 3 of recovery-options: no unauthenticated acceptance).
4. **Accepting more than named**, a row inside an earlier seal, or a row that is itself audit
   control evidence (`system.audit_*` events: seals, key transitions, the state marker, publication
   markers). Those stay BROKEN; their repair is a separate decision.
5. **An online path.** No API, gRPC, web or CLI-over-HTTP route; no admin token, session or step-up
   can do it (constraint 2: a stolen admin session must not bless tampering).
6. **Losing the evidence.** The tampered bytes are kept in the signed record; deleting, altering,
   moving or replaying the record reads BROKEN (constraint 5).
7. **A later change of the same row** passing because the row was once accepted.

## 4. Options

| | (A) Refuse, as today | (B) Repair from the proven original | (C) Seal in place |
|---|---|---|---|
| What it is | No command. Restore an older archive or run on a broken chain | An offline key-holder command puts the row's **original bytes** back, taken from any copy (a backup archive, a dump, a SIEM record) whose canonical hash equals the certified hash. The modified bytes go into a signed seal record. Verdict afterwards: a new `REPAIRED` | The modified row stays. A seal record names it with its certified hash and the digest of its current bytes; the walk links through the certified hash; the row is flagged as not authentic in every view |
| Evidence needed | n/a | A signed pin for the row (§2) **and** a copy of the original whose hash matches it. The hash match is the proof, so the copy's own trust does not matter | A signed pin for the row only |
| Content after | Forged row in every view, BROKEN | Authentic row in every view, no flag needed; the tampered bytes are in the record for the auditor | Forged row in every view, with a flag each view must render |
| Checkpoints | Refused for good | Resume after the repair | Resume after the seal |
| Build cost | None | Medium: one admin command beside `accept-loss`, a seal record kind (v2), both verifiers, a new verdict, the drill. No API contract change | Medium-high: as (B), plus a per-row integrity field on the audit API, CLI, web, export, evidence pack and SIEM payloads (the contract rule: every caller in one change) |
| Residual risk | Notarisation stops after the break: later tampering is not caught by a checkpoint | A KEK holder who also holds the recovery key can repair; bounded by the record, the verdict and the off-host anchors that still show the original | Every view that forgets the flag presents a forged event as genuine (requirement 2), and that failure is silent |
| When no original copy exists | n/a | Refused; the operator stays with (A)'s options | Works |

**Why not (A) alone:** a single `UPDATE` by a database writer stops checkpoint notarisation for the
rest of the deployment's life unless the operator throws away every write since the last good
archive. That makes the break itself a denial of the tamper-evidence feature.
**Why not (C):** its one advantage (no original needed) is bought with requirement 2: the forged
event stays in the database and must be flagged by every reader, now and in every future one. A
missed flag is invisible. The case it covers (a proven modification with no surviving copy of the
original anywhere) keeps (A)'s two options.

## 5. Decision (proposed): option (B), `keyorix-server admin audit repair-row`

### 5.1 Authority

- Offline, every server stopped, the exclusive admin lock, the master passphrase (the checkpoint
  key): the same posture as `accept-loss` (constraint 2).
- **Recovery key and two names, not two people:** the command also requires the local recovery key
  (`--recovery-key -`, stdin), and two distinct names, `--operator` and `--approver`; the record
  stores both names and the OS user. Custody is one secret, the passphrase.
  `admin recovery-key rotate` asks for neither the old recovery key nor the passphrase, so one person
  with the passphrase and a shell on the host can rotate the recovery key and run the repair alone
  with two typed names. The inputs prove that whoever ran it had the passphrase and a valid recovery
  key, not that two people took part. A rotation writes `admin.recovery_key.rotated` ("now
  generation N") into the chain and tries to notify every admin, which is how a rotation just
  before a repair can be noticed afterwards. The help and the runbook say this plainly (corrected
  2026-12-22; the earlier text claimed the passphrase and the recovery key sit with different
  people, which the code does not enforce). Real two-person control is not designed; it is
  future work, to be opened when a customer asks (Andrei, 2026-12-22).
- No step-up and no online approval flow: there is no session offline, and the online variant was
  rejected for `accept-loss` for the reason in requirement 5.

### 5.2 What it checks before writing

1. A fresh walk is BROKEN at exactly the ids named with `--modified-id` (repeatable), each break a
   modification shape (§2), not a gap.
2. For each id, a signed pin fixes the certified hash H (the plan names the artifact). No pin:
   refused (requirement 3), with the message that the options of runbook §7 remain.
3. `--original <file>`: an `admin backup` archive, a JSON row export, or a `pg_dump`/SQLite file
   copy. The command extracts row N and computes its canonical hash. It must equal H; otherwise
   refused, "this copy is not the original either". The source's digest is recorded.
4. The row is not a `system.audit_*` event, not inside an earlier seal, not already repaired
   (requirement 4, 7).
5. With the named rows replaced by their originals, the whole walk is clean except for breaks
   already sealed. Otherwise refused, naming the next break.
6. The plan prints, per row: the certified hash and its source, the current (modified) bytes and
   the original bytes side by side (field by field), the source of the original, and that the
   verdict will read `REPAIRED` from then on and never `VALID`. Nothing is written without
   `--confirm`.

### 5.3 What it writes (the `accept-loss` order, so a crash reads BROKEN and a resume finishes)

1. The seal record, `v: 2`, kind `repair`: per row `id`, `certified_hash`, `pin_source`,
   `modified_digest`, `modified_row` (the canonical bytes, so the auditor keeps the tampered
   content without the operator's evidence copy), `original_source_digest`; plus `operator`,
   `approver`, OS user, reason, evidence digest. A v1 reader rejects `v: 2`, so an older binary
   reads BROKEN, never VALID (recovery-options, "Upgrade and rollback impact").
2. The original bytes back into the row.
3. One in-chain event, `system.audit_row_repaired`, naming the seal and the ids.
4. A fresh checkpoint and high-water mark bound to the seal list (constraint 7).
5. The verification state, with the break moved to its accepted list.

`--resume-seal <digest>` works as for `accept-loss`. `rotate-kek` and `migrate-provider` carry the
record over (constraint 6). With ADR-127 publication on, step 4 is published like any checkpoint.

### 5.4 What the verifiers print afterwards

- New verdict **`REPAIRED`**, exit code **5**, rank between `VALID` and `SEALED` (`VALID` <
  `REPAIRED` < `SEALED` < `INDETERMINATE` < `BROKEN`; a chain with both a loss and a repair reads
  `SEALED` and lists both). Online status `repaired`; posture `chain_verified: false`; the
  `keyorix_audit_verify_*` gauges gain the value.
- `verify-audit` lists, under each repair seal: `audit event #18 was MODIFIED after it was written
  and restored from <source digest> on <date> by <operator>, approved by <approver>; modified bytes
  kept in the record (sha256 ...)`. `--json`: `seals[].kind = "repair"`, `seals[].rows[]`.
- `audit logs` and the API show the original row, with no flag (requirement 2 is met by the
  content itself). The event `system.audit_row_repaired` is in the trail like any other event.
- Why a new verdict and not `SEALED`: `SEALED` tells a reader "events are missing, the rest is
  authentic"; after a repair nothing is missing and a row was forged. Scripts that map exit 4 to
  "accepted loss" must not report a repair as one.

### 5.5 What stays as it is

`accept-loss` keeps refusing a modified row (its error gains "see `admin audit repair-row`"). A
modified row with no pin, or with no surviving original, stays BROKEN with today's two options.
`admin backup` still does not check the chain (a separate open decision in known-limitations.md).

## 6. Test plan for the implementation (red first, SQLite and PostgreSQL)

All in `internal/core` and `server/admin`, each on SQLite and on PostgreSQL (`kpg`, `closures-pg`),
plus the independent verifier and a differential test (constraint 8).

| Test | Shows |
|---|---|
| `TestRepairRow_ProvenOriginal_RepairedNeverValid` (UPDATE row 18, repair from a backup archive, full verification twice, restart) | `REPAIRED`, exit 5, never `VALID`; checkpoints resume |
| `TestRepairRow_OriginalHashMismatch_Refused` (a copy with one byte changed) | nothing written |
| `TestRepairRow_Unpinned_Refused` (row after the newest signed artifact) | requirement 3 |
| `TestRepairRow_RehashedRewrite_PinFromNextRow` (row rewritten with a recomputed hash) | H comes from the next row's `prev_hash` under a pin |
| `TestRepairRow_ControlEvent_Refused`, `TestRepairRow_InsideEarlierSeal_Refused`, `TestRepairRow_UnnamedSecondBreak_Refused` | requirement 4 |
| `TestRepairRow_RowChangedAgainAfterRepair_Broken` | requirement 7 |
| `TestRepairRow_SealRecordDeletedOrAltered_Broken`, `..._EventRemoved_Broken`, `..._RecordReplayedOnAnotherDB_Broken` | requirement 6 |
| `TestRepairRow_V1VerifierReadsBroken` (an older `auditverify` reading a v2 record) | requirement 1 across versions |
| `TestRepairRow_CrashAtEachStep_ReadsBrokenThenResumes` | §5.3 order |
| `TestRepairRow_RequiresRecoveryKeyAndApprover`, `TestRepairRow_SameNameForBoth_Refused` | §5.1 |
| `TestRepairRow_CarriedOverRotateKEK` | constraint 6 |
| `TestRepairRow_NoOnlineRoute` (route and RPC registry: no handler reaches the repair) | requirement 5 |
| `TestDifferential_RepairSeal` (core vs `auditverify` over seeded databases) | constraint 8 |
| `scripts/drills/accept-loss.sh` gains a repair leg, or a new `scripts/drills/repair-row.sh`, on both backends | the operator path end to end |

Coordination: step 2 of §5.3 updates a row of `audit_events`, a table the audit write path owns
(OPT-AUDIT-RT-1's area). The write is a single admin-time statement under the exclusive lock, not a
change to the write path; check the area's owner and any table trigger before building it.

## 7. Needs coordinator (Andrei's gate)

| # | Question | Recommendation |
|---|---|---|
| Q1 | Allow continuing after a modified row at all | Yes, as option (B): repair from a copy proven by hash, never seal forged content in place |
| Q2 | Two-person rule as passphrase plus recovery key plus two names, offline | Yes. A true two-login approval needs an online path, which requirement 5 forbids. (2026-12-22: this is not two-person control, see §5.1; one person with the passphrase can rotate the recovery key and act alone) |
| Q3 | New verdict `REPAIRED` (exit 5) rather than reusing `SEALED` (exit 4) | New verdict: the meaning differs, and exit-code consumers must be able to tell |
| Q4 | No original copy exists: stay BROKEN (today's options) rather than seal in place (C) | Stay BROKEN |
| Q5 | `system.audit_*` control events excluded from repair in the first version | Yes |
