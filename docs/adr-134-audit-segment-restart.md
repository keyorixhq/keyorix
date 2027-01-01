# ADR-134: Segment restart of the audit chain after a break, with a signed marker

**Status:** Accepted (Andrei, 2026-12-22). Andrei decided on 2026-12-10 to build this ("do
it", #4824) and on 2026-12-22 accepted decisions D1 to D7 (§13) together with the
FABLE-AUDIT-SEGMENT-REVIEW-1 review findings F1 to F17. **As built (2026-12-24, `main`, not in v0.97.0
or earlier):** the #5926 fix (closed), hash v3 and the version registry, the restart record format and the
`RESTARTED` verdict, the notice (D7) on the API, the web page, the CLI and the evidence pack, and
on gRPC audit reads (#6047), and `admin audit restart-chain` with `--confirm --plan` and
`--resume-seal` (#6024), the refusals while a restart is unfinished (section 11), the server
minting the deployment id on the first start at which the trail verifies (#6065), and the drill
`scripts/drills/restart-chain.sh` (#6064; it no longer exits 77; no
passing run is recorded here), and the schema-epoch floor 16, which makes an epoch-15
binary refuse to start once an epoch-16 binary has opened the database
(`internal/storage/factory_schema_epoch.go`; checked 2026-12-25). Not built: exit 7 in `keyorix audit verify` (it exits 1).
Known limits as built: offline `verify-audit` names `--resume-seal` for an unfinished restart
only from a present, authentic verification state row (section 4.4, #6169), and a trail that was
broken before it was ever bound cannot be planned (runbook section 7, option 5). Open limits of the
deployment id mint (L1 cross-replica reverse race; L3 no marker to compare, decision pending):
section 11, "the deployment id mint and its open limits".
**Date:** 2026-12-18, revised 2026-12-22
**Related:** ADR-029 and its accepted hash-v3 amendment (the row `hash_version` and the
version registry this ADR uses), ADR-092, ADR-112 Amendment 9, ADR-127 (published anchors),
ADR-129 (witness for `admin restore` and `accept-loss`), ADR-131 (append scaling), ADR-132
(retention partitioning), the [modified-row repair draft](adr-draft-audit-modified-row-repair.md)
(built as `admin audit repair-row`), [runbook](operator/audit-chain-break-runbook.md)
sections 7 and 8, issues #4824 and #5926.

## 1. The question

A standing break of the audit chain refuses every checkpoint. Nothing written after the break
is notarised again, so new tampering after it is not caught by a checkpoint, an anchor or the
witness. Today an operator has three ways out of a break, and none fits the remaining cases:

- `admin audit accept-loss` seals rows that are **gone** (a gap, a certified truncation). It
  refuses a modified row: "that is a modified row, not a lost one".
- `admin audit repair-row` puts a modified row back from a copy whose hash equals a hash a
  signed artifact certified. It refuses when there is no such copy or no such pin.
- Restore a known-good archive (losing every write since it), or keep running broken.

Left over: a modified row with no surviving original, a modified row nothing signed pins, a
modified `system.audit_*` control event, a rewrite of many rows, and a verification-state
discontinuity on an intact chain ([runbook](operator/audit-chain-break-runbook.md) section 8).
For each of them the alarm never clears, for the life of the deployment.

Andrei's decision (2026-12-10): a new chain segment starts with an explicit, signed break
marker. The old segment stays verifiable up to the break and reports the break honestly.
Nothing is rewritten or deleted.

### 1.1 Terms

- **Segment restart**: what this ADR adds. It is the command `admin audit restart-chain`, its
  seal record (kind `restart`, the **segment restart record**), its first row (the
  **genesis row**) and the verdict `RESTARTED`. Wherever the noun could be confused with
  the restart anchor below, this ADR says "segment restart", not "restart" alone.
- **Restart anchor**: an existing, unrelated object (#4351). It is the retention anchor a
  purge writes when it empties the table or when the survivors start at the genesis constant:
  genesis `prev_hash`, no `entry_hash` (`isRestartAnchor`, `internal/core/audit_retention.go`).
  It keeps its name. This ADR only says how it interacts with a segment restart (§10.1).
- **Chain segment**: the rows between two segment restarts. The incremental online verifier
  already uses "segment" for a slice of one walk (`auditVerifyMinSegmentWidth`,
  `internal/core/audit_verify_incremental.go`). This ADR always says **chain segment**,
  **closed segment** or **current segment**. Code names use `restart`.

## 2. Facts (main at `8202831a0`, 2026-12-22, read in the code)

- Verdicts and exit codes of `keyorix-server admin verify-audit`
  (`internal/auditverify/verify.go`, `Result.ExitCode`): `VALID` 0, `BROKEN` 1,
  `INDETERMINATE` 2, `SEALED` 4, `REPAIRED` 5. 3 means "no result" (the command failed). Rank
  `VALID < REPAIRED < SEALED < INDETERMINATE < BROKEN`. `keyorix audit verify` (CLI) uses 4
  and 5 for the same verdicts (`cli/cmd/audit.go`). In the CLI, 6 already means "server
  unreachable" (`cli/cmd/exitcodes.go`). 7 is free in both.
- Seal records live in the `audit_seals` metadata row: one line per record,
  `aseal-v1 \x1f base64(payload) \x1f kid \x1f mac`, MAC = HMAC-SHA256 under the KEK-derived
  checkpoint key over `"auditseal-v1\x00" + kid + "\x00" + payload`
  (`internal/auditverify/seal.go`, `internal/core/audit_seal.go`). Records chain by `seq` and
  `prev` (digest of the previous payload). `v: 1` is an accepted loss, `v: 2` kind `repair`.
  `ParseSeals` refuses every other `v`, so an older reader reads a newer record as BROKEN.
  Without the checkpoint key, seal records are untrusted and the verdict is BROKEN.
- Checkpoints and the high-water mark are bound to the seal list. Canonical form v2 carries
  the seal count and the newest seal's digest; v3 adds the deployment id
  (`internal/auditverify/checkpoint.go`). A checkpoint written under one seal list does not
  authenticate under another. (Checkpoint canonical "v3" is not row hash version 3. This ADR
  says "checkpoint form" for the former and "hash version" for the latter.)
- The offline verifier checks only the **latest** checkpoint and the high-water mark, under
  the current seal binding (`enforceCheckpoint`, `internal/auditverify/verify.go`). The online
  tail check starts at the latest checkpoint's head (`auditTailCheck`,
  `internal/core/audit_verify_incremental.go`). Older checkpoint rows are never re-verified.
  Both walks stop at the first break (`walkChain` returns at `FirstBrokenID`), so listing
  every break is new code in both.
- The row hash is unkeyed (`internal/auditverify/hash.go`). The verifier tries the v2 TLV and
  the pre-#1452 encodings on every row; nothing in the row says which one it is. The hash-v3
  amendment of ADR-029 (accepted 2026-12-22, built: `audit_events.hash_version`, `models.go`) adds `audit_events.hash_version` and
  the **version registry**: NULL = legacy trial; a registered value is verified with its
  encoder only; any other value is BROKEN; a NULL row after any non-NULL row is BROKEN; a value
  is never reused. Value 4 is reserved there for this ADR's genesis row.
- The append path links each new row to the current head (`chainAuditBatch(batch, headHash)`,
  `internal/storage/store/local_audit_chain.go`). It knows nothing of a pending record.
  `storeRecoveryKeyRecord` (`server/admin/recovery_key.go`) writes a metadata record and its
  audit row in one transaction; the segment restart reuses that pattern (§4.4).
- `repair-row` requires the master passphrase, the recovery key on stdin and two different
  names. The recovery key is checked against the stored recovery-key record
  (`checkRepairRecoveryKey`, `server/admin/audit_repair_row.go`). It gates the shipped
  binary; no record is signed with it. `admin recovery-key rotate` asks for neither the old
  recovery key nor the passphrase (`runRotateRecoveryKey`, `server/admin/recovery_key.go`, which
  only takes the exclusive database lock). It writes `admin.recovery_key.rotated` with the new
  generation number.
- Retention (`PurgeAuditLogs`, `internal/core/audit_retention.go`;
  `DeleteAuditLogsBefore`, `internal/storage/store/local_audit.go`) deletes an id prefix
  chosen by `event_time`. In the same transaction it writes a signed retention anchor. The
  **ordinary** anchor stores the first survivor's stored `prev_hash` and `entry_hash`,
  whatever they are. Only when the table is empty, or the first survivor's `prev_hash` is the
  genesis constant, does it write the **restart anchor** of #4351. Both carry the cumulative
  count of purged chained rows (#3257). `readAuditSeals` does not require the in-chain event
  of a seal record when the anchor proves it was purged. The purge does not look at the
  verdict, and on a broken chain it can bring the verdict back to VALID. That was issue #5926
  (closed 2026-12-23, fixed: §10.1 rule 7, the v4 retention anchor's `purged_break`),
  reproduced on SQLite and PostgreSQL in the ADR-134-REVISE-1 session.

## 3. What must hold

1. **Never VALID again.** Once a segment restart exists, no verifier reports the deployment
   `VALID`, `SEALED` or `REPAIRED`, on either backend, in the posture or the evidence pack,
   after any number of full verifications or retention purges.
2. **The closed segment stays as it was and keeps reporting its break.** Every row of it
   stays in place until retention removes the whole segment (§10.1). A change to any column of
   any of its rows after the segment restart reads BROKEN: the record holds one digest over
   every row (§5.1).
3. **No segment restart without the key.** A database writer without the checkpoint key
   cannot make a marker that authenticates, so cannot clear an alarm.
4. **No online path.** No API, gRPC, web or CLI-over-HTTP route; a stolen admin session or
   token cannot restart a chain.
5. **The person is recorded**: in the signed record, in the chain and in every verify report.
   The names are typed, not authenticated, and every report says so (§4.1).
6. **Narrowest tool first.** Where `accept-loss` or `repair-row` would take the break, the
   segment restart refuses and names that command. Where a repair would be possible if the
   original were found, the plan says so (§4.3).
7. **One chain format version mechanism**: the registry of the ADR-029 amendment (§9).
8. **Every state has one defined result.** Each operation in each half-done state either
   completes, resumes or refuses with a named reason (§10.2).

## 4. Operator flow

### 4.1 Who may run it

Offline only, the same posture as `repair-row`: every server stopped, the exclusive database
lock (`--force` refused), the master passphrase (from which the checkpoint key is derived),
the recovery key on stdin, and two different names, `--operator` and `--approver`. No route
of the running server reaches it.

> **Decided (D1, Andrei, 2026-12-22): offline only.** A session or token must not be able to
> end an alarm, and no online route can be made as strong as the exclusive offline lock with
> the passphrase. There is no break-glass session offline, and the server's break-glass
> activation is an access grant, not a key-holder action.
>
> **Custody is one secret, the master passphrase.** The recovery key adds a ceremony, not a
> second factor: `admin recovery-key rotate` replaces it on the host without the old key and
> without the passphrase. So one person with the passphrase and a shell on the host can rotate
> the recovery key, receive a valid one, and run the segment restart alone, typing two names.
> The names are typed, not authenticated.
>
> - What the inputs prove: the person had the passphrase (otherwise the record does not
>   authenticate), and either held the current recovery key or rotated it on the host.
> - What they do not prove: that two people took part, or that the names are real.
> - How it can be noticed afterwards: the record stores the recovery-key generation it was
>   checked against (`recovery_key_generation`). A rotation shortly before the segment
>   restart shows in the chain as `admin.recovery_key.rotated` ("rotated the recovery key (now
>   generation N)"). That event lands in the segment that the segment restart closes, where it stays
>   readable and is covered by the record's digest. Every verify report prints the
>   generation next to the names.
>
> Real two-person control is not designed now. It is future work (§14), to be opened when a
> customer asks.

### 4.2 The command

```text
keyorix-server admin audit restart-chain \
  --expect-first-broken-id <id> \
  --operator "<name>" --approver "<name>" \
  --reason "<incident or ticket, no secrets>" \
  --evidence-sha256 <digest of the evidence copy and the verify-audit --json report> \
  --recovery-key - [--passphrase-file <f> | --passphrase-fd <n>] \
  [--anchor <export-checkpoint file> | --anchor-sha256 <hex>] [--anchor-dir <dir> ...] \
  [--no-original-available <id> ...] [--no-anchor-dir-acknowledged] \
  [--confirm --plan <digest>] [--resume-seal <digest>] --config <keyorix.yaml>
```

> **As built (2026-12-28).** The command has these flags and no others besides the global ones
> (`server/admin/audit_restart_chain.go:100-112`, `server/admin/admin.go:64`):
> `--expect-first-broken-id`, `--operator`, `--approver`, `--reason`, `--evidence-sha256`,
> `--recovery-key` (must be `-`), `--no-anchor-dir-acknowledged`, `--confirm`, `--plan`,
> `--resume-seal`, `--config`, and the passphrase flags `--passphrase-file` and
> `--passphrase-fd` (`--passphrase-stdin` and the global `--force` exist but this command refuses
> them: stdin carries the recovery key, and it takes the exclusive database lock;
> `server/admin/audit_restart_chain.go:125-126,187`).
> `--anchor`, `--anchor-sha256`, `--anchor-dir` and `--no-original-available` in the block above
> are not built: the command refuses them as unknown flags. Exit codes: 0 restarted or resumed;
> 1 refused, plan printed with nothing written, or a write that stopped part way
> (`server/admin/audit_restart_chain.go:95-96`).

- `--expect-first-broken-id` is the id the operator read in the break report. A different
  first broken id refuses ("the chain breaks at #N, not #M: read the current report"). It
  stops a segment restart planned on an old report.
- `--plan <digest>` (F6). The plan run prints a **plan digest**: SHA-256 over the canonical
  JSON of every record field that describes the chain (`closed.*`, `reclosed[]`, `before`,
  `lost_events`, `rollback_check`). `--confirm` requires `--plan`. The confirm run builds the
  plan again under the lock. If its digest differs, it refuses and prints the new plan and
  digest. `closed.rows_digest` covers every row, so any change to the chain between the two
  runs changes the digest. `--evidence-sha256` stays a value the operator types. The plan
  digest is the comparison the tool makes.
- `--no-original-available <id>` (F7) is required for each modified row whose original hash a
  signed artifact still pins (§4.3).
- `--anchor`, `--anchor-sha256`, `--anchor-dir` and the configured
  `audit.anchor_publication.dir` are read exactly as `accept-loss` reads them (ADR-129 §5.2).
  Each authenticated anchor is a pin. An unreadable directory refuses. An anchor under a seal
  list the database does not hold refuses as a rollback.
- `--no-anchor-dir-acknowledged` (F8). The plan prints whether an anchor directory, an anchor
  file or the SQLite witness was read. With none of them (PostgreSQL without
  `audit.anchor_publication.dir` and without `--anchor`), the command refuses unless this flag
  is given. The record then stores `rollback_check: none`. The reason: without them, a
  database rolled back to before an earlier segment restart is not detected as a rollback
  (§7).

### 4.3 What it checks before writing

1. A fresh full walk under the checkpoint key, listing every break (§6.1). The command
   accepts two cases. Either the current segment is `BROKEN`, or (F9) the only breaks are in
   closed segments (a **reclose**: §5.1, `reclosed[]`). It refuses:
   - on `VALID`, `SEALED`, `REPAIRED` or `RESTARTED`: "nothing to restart";
   - on `INDETERMINATE`: "an untrusted verification state: run a full verification first";
   - on the pre-#1452 encoding: run `migrate-chain-encoding`;
   - on a key mismatch: see the key-rotation runbook;
   - on an unfinished seal or repair: complete it first;
   - on an unfinished segment restart: run `--resume-seal` (§4.4; one exception is in §10.2);
   - on a segment restart record that does not authenticate, or an altered earlier record.
     That is a deliberate dead end, as an altered seal record is today: restore a backup
     (runbook option 2).
   - (F12) on a break of kind `unknown_version` whose value is higher than the newest version
     this binary knows: "written by a newer binary: upgrade first". The record could not
     describe those rows correctly. Only a value no release ever writes is restartable: 0, the
     reserved 1 and 2, negative values, and values below the newest known one that the
     registry does not define.
2. Requirement 6: it runs the `accept-loss` and `repair-row` planners over the same walk. If
   one of them would take **every** break, it refuses and names the command. A break mixing
   kinds (a gap plus a modified row with no original) is taken by the segment restart.
3. (F7) For each `modified` break, the planner checks whether a signed artifact still pins
   the row's original `entry_hash`: a checkpoint, anchor or witness whose head is at or after
   the row, and which the stored hashes still recompute to. If one does, the plan prints:
   "row #N can be repaired with `repair-row` when its original is found (backup, SIEM copy,
   replica); a segment restart keeps the changed content for good". The command then refuses
   unless `--no-original-available N` names that row. The record stores the pinned hash and
   the pin's source for that break (`breaks[].pinned_original`).

> **Decided (D2, Andrei, 2026-12-22): scope (a), with three guards.** The segment restart
> takes any standing break that neither `accept-loss` nor `repair-row` takes: a modified row
> without original or pin, a modified control event, a rewrite of many rows, a
> verification-state discontinuity on an intact chain. Each of these leaves the same permanent
> alarm today, and the marker records each the same way. Scope (b) (modified rows only) would
> have needed a second mechanism for the rest. The guards: the plan digest (F6), the
> "repairable" notice (F7), and the refusal of rows written by a newer binary (F12). Without
> them, a wide scope could record changes made after the operator read the plan, replace a
> possible repair, or freeze valid rows of a newer version.
>
> **As built (#6302).** `--resume-seal` never completes over a verification-state
> discontinuity: a state row that is missing although the chain records one, that does not
> decode or authenticate, or that carries a discontinuity other than the restart's own does
> not read as unfinished (`auditRestartStepsMissing`,
> `internal/core/audit_seal_restart_apply.go:205-227`), and the resume refuses it
> (`:480-482`). It never completes below a checkpoint or high-water mark that authenticates
> under the current seal list: every checkpoint page and the mark are compared, not only the
> newest row (`auditRestartResumeLowerProblem`, `:240`, refusal at `:501-505`). Such a loss
> is recorded only by a new segment restart record that names it and its reason.

4. The plan is printed, and nothing is written without `--confirm --plan <digest>`:

```text
Segment restart plan for the audit chain (writes nothing without --confirm --plan <digest>)
  current segment 1: audit events #1 through #1041 (1041 rows)
  first broken row:  #18  the row was changed after it was written (entry_hash does not recompute)
  before #18:        pinned through #12 by checkpoint #3 (2026-12-01T09:00:00Z); unpinned #13 through #17
  after #18:         unpinned #19 through #1041
  original of #18:   not pinned by anything signed (repair-row cannot prove a copy)
  further breaks:    none
  closed tail:       #1041 7c1e... (1041 rows, rows digest 93ab...)
  rollback check:    anchor directory /var/lib/keyorix/anchors (3 anchors read)
  accept-loss: refused (a modified row, not a lost one)
  repair-row:  refused (no original copy given; nothing to compare with)
After the segment restart:
  segment 1 is closed: it stays BROKEN at #18 in every report, and any later change to its rows reads BROKEN
  segment 2 starts with event system.audit_chain_restarted; checkpoints resume for it
  'admin verify-audit' reads RESTARTED (exit 7) from now on, never VALID
  recorded: operator "<name>", approver "<name>" (typed, not authenticated), host user "<os user>",
            recovery key generation 3, reason, evidence digest
Plan digest: 5d0c41...
Nothing was written: re-run with --confirm --plan 5d0c41... to restart the chain.
```

When a signed artifact pins the original of a modified row, the "original of" line reads
instead: `original of #18: pinned by checkpoint #9; repair-row can restore it when the
original is found. A segment restart keeps the changed content: pass
--no-original-available 18`.

### 4.4 What it writes, in order

1. **One database transaction**, under the chain lock (PostgreSQL advisory lock, SQLite writer
   lock) and inside the exclusive database lock the command already holds (F2):
   - the segment restart record (§5.1), appended to `audit_seals`, and
   - the genesis row of the new segment (§5.2), event `system.audit_chain_restarted`.

   Either both exist or neither does. Both are rows of the same database, and
   `storeRecoveryKeyRecord` already writes a record and its audit row this way.
2. A fresh checkpoint over the **current head of the new segment**, bound to the new seal
   list; the high-water mark; the SQLite host witness. When `lost_events` is positive, the
   mark and the witness are lowered exactly as `accept-loss` lowers them (F10). If any of
   these writes fails, the command fails, and the deployment is in the unfinished state.
3. The anchor publication, when `audit.anchor_publication.dir` is set. If it fails, the
   command prints a WARNING and carries on, as `accept-loss` does
   (`server/admin/audit_accept_loss.go`). A resume publishes again.
4. The verification state, with the closed segment's breaks in its accepted list (kind
   `restart`). If this fails, the command fails, and the deployment is in the unfinished state.

After step 4 the command appends an in-chain `system.audit_chain_restart_completed` event
(`internal/core/audit_seal_restart_apply.go:106`, appended at `:571`, after step 4 saved). Its
description names the record digest, the closed segment and the certifying checkpoint
(`auditRestartCompletedText`, `:110-117`). A verification state that lacks the restart's
accepted entry while this event exists reads as a state put back over the completed restart
(a discontinuity), not as an unfinished restart: the verdict then says "completed at audit
event #N, but the persisted verification state does not carry it"
(`auditRestartMissingProblem`, `:338-343`; the event is found by `auditRestartCompletedAt`,
`:318`). If the event cannot be appended, the restart stands and the result carries the
problem (`CompletionProblem`, `:572`); the restart then has no completion event.

**Unfinished** means the record and the genesis row are committed, but the newest checkpoint,
the high-water mark, the witness or the verification state is still bound to a seal list
without the record. Such a deployment reads BROKEN: "segment restart #k is unfinished: run
admin audit restart-chain --resume-seal <digest>". Every operation that refuses on BROKEN
refuses, so a server started in this state takes no checkpoint. It may append rows. They
link to the genesis row or to later rows, as for any head.

> **As built (2026-12-29, #6169).** Offline `verify-audit --checkpoint-key-file <key>` reads an
> unfinished restart BROKEN with the online text (`internal/auditverify/restart_unfinished.go`,
> held equal to `auditRestartMissingProblem` by
> `internal/core/audit_restart_unfinished_offline_test.go`), naming `--resume-seal <digest>`, or
> "completed at audit event #N" for a completed restart whose state row was put back. Known
> limit: it makes that diagnosis only from a verification state row that is present,
> authenticates under the key and records no discontinuity, or whose only discontinuity is this
> restart's own seal record (a server saved it between the crash and the resume;
> `internal/core/audit_seal_restart_apply.go:224`). A missing or garbled row keeps its
> own BROKEN reason; a deployment that never saved a row reads RESTARTED offline while the online
> walk reads it unfinished. The drill asserts the digest offline and online
> (`scripts/drills/restart-chain.sh`, step 5).

`--resume-seal <digest>` completes it. It checks that:
- the record authenticates;
- its genesis row exists and matches it;
- the new segment, from the genesis row to the head, walks cleanly.

Then it does steps 2 to 4 over the current head. Rows a server appended in between are
certified with it, as the resume of an `accept-loss` already does for a state behind the seal
list (`auditStateBehindSeals`). As for `accept-loss`, nothing is written without the digest,
and a resume of a record the operator did not just write is treated as a rollback until proven
otherwise. A crash before the transaction of step 1 commits leaves nothing behind.

### 4.5 What it prints after `--confirm`

```text
Restarted: segment restart record #1 (record 4be0...). Segment 1 is closed at #1041, BROKEN at #18 as recorded.
Segment 2 starts at #1042 (system.audit_chain_restarted). New checkpoint #57 certifies through #1042.
Published the new checkpoint to /var/lib/keyorix/anchors/anchor-restart-1-1042.json (audit.anchor_publication.dir).
Next: start every server on a binary that knows hash version 4 (an older one reads the chain BROKEN).
'keyorix-server admin verify-audit' now exits 7 (RESTARTED). Export a fresh anchor with
'keyorix-server admin audit export-checkpoint' into every other anchor directory and keep it with the evidence.
```

The example is used throughout this ADR: record #1 (`seq` 1) is the first segment restart
and opens segment 2. File names and messages carry the record's `seq`, never the segment
number (F17).

## 5. The marker

The marker is two objects that name each other: a MAC'd record in the seal list, and a
self-describing genesis row in the chain. They are written in one transaction (§4.4), and
neither is valid without the other.

### 5.1 The segment restart record (seal record `v: 3`, kind `restart`)

Stored and MAC'd exactly as every seal record (`aseal-v1` line, HMAC-SHA256 under the
KEK-derived checkpoint key, domain `auditseal-v1\x00` + kid), chained by `seq` and `prev`.
`v: 3` makes every existing reader refuse it (BROKEN, never VALID).

| Field | Meaning |
|---|---|
| `v`, `seq`, `prev`, `at`, `kind` = `restart` | as every seal record |
| `deployment_id` | the trail's deployment binding; a record replayed into another deployment does not match |
| `operator`, `approver`, `os_user`, `host` | who ran it. `operator` and `approver` must differ (case-insensitive). Typed or read from the host, not authenticated (§4.1) |
| `recovery_key_generation` | the generation of the recovery key the command checked (F4) |
| `reason`, `evidence` | as `accept-loss` (no secrets; the SHA-256 of the evidence copy) |
| `plan` | the plan digest the operator confirmed (F6) |
| `segment` | number of the new segment (2 for the first segment restart) |
| `canon` | version of the canonical row bytes below (1) |
| `closed.from` | first row of the closed segment: id, and the hash it starts from (genesis constant, retention anchor or the previous genesis row's derived `prev_hash`) |
| `closed.tail` | last row of the closed segment: id and stored `entry_hash` |
| `closed.rows` | number of rows of the closed segment at restart time (ids can skip on PostgreSQL) |
| `closed.purged_before` | the cumulative purged count of the authenticated retention anchor at restart time (0 without one) (F1, F10) |
| `closed.rows_digest` | SHA-256 over the canonical bytes of **every** row from `closed.from.id` to `closed.tail.id`, in id order (F3, F5) |
| `closed.pins[]` | every authenticated pin on a row of the closed segment: id, hash, source (checkpoint id, high-water, verification state, retention anchor, witness, anchor file digest, earlier seal). Empty when nothing signed pins any row (F14) |
| `closed.breaks[]` | the first 1,000 breaks in id order: id, kind (`modified`, `linkage`, `missing`, `null_column`, `control_event`, `state_discontinuity`, `unknown_version`) and the stored `entry_hash`. A `missing` entry carries the id range and the hashes of its neighbours. A `state_discontinuity` entry names the state, not a row. `pinned_original` (hash and source) is set for a modified row whose original is pinned (F7). The list is for the report; integrity comes from `rows_digest` |
| `closed.break_count` | the total number of breaks |
| `reclosed[]` | (F9) only for a reclose: for each earlier closed segment that changed after its restart, its number, the `seq` of its record, and the new `rows`, `rows_digest`, `pins[]`, `breaks[]` and `break_count` as found |
| `before` | newest authenticated certification before the segment restart (events, head id, head hash, source), as `accept-loss` |
| `lost_events` | (F10) `before.events` minus the certified count after the restart (§6.1), when that is positive; otherwise 0 |
| `rollback_check` | what the rollback check read: `anchor_dir`, `anchor`, `witness`, or `none` with `--no-anchor-dir-acknowledged` (F8) |
| `anchor` | the `--anchor` file or digest, when given |

**Canonical row bytes, version 1 (F5).** A TLV of every column of `audit_events`, in this
order:

1. `id`
2. `event_type`
3. `user_id`
4. `secret_node_id`
5. `project_id`
6. `ip_address`
7. `description`
8. `success`
9. `event_time` (Unix microseconds)
10. `diff`
11. `impersonated_by`
12. `acting_as`
13. `impersonation`
14. `actor_type`
15. `machine_identity_id`
16. `request_id`
17. `prev_hash`
18. `entry_hash`
19. `hash_version`

Each field is `u64be(1 + len(value)) || presence || value`. The presence byte is `0x00` for
NULL, with no value bytes, and `0x01` for a set value. The value is text in the form the v2
TLV uses: decimal integers, `true`/`false`, strings as stored. One row's bytes are
`u64be(len(row)) || row`. Then:

```text
rows_digest = SHA-256( u64be(21) || "keyorix-audit-rows-v1" || row_1 || ... || row_n )
```

A column added to `audit_events` later needs a new `canon` version. The golden test between
the store and `auditverify` lists the model's columns by reflection, so it fails until that
is done.

What the record commits to: every column of every row of the closed segment, as it was at
restart time. Any later edit, insert or delete inside the closed segment changes
`rows_digest` or `rows`, so it reads BROKEN. The only exception is a retention purge of the
whole segment (§10.1). This replaces the earlier draft's per-row digests for the first 1,000
breaks and its undigested spans beyond them. Under that draft, a row inside a span could be
rewritten after the restart unseen, and the attacker chose which rows fell past entry 1,000
(F3).

### 5.2 The genesis row (hash version 4)

One row, `event_type = system.audit_chain_restarted`, written in the transaction of §4.4.
Its description names the record (`seq`, digest, segment) and the closed tail id. The event
type carries the control prefix `system.audit_` (`auditControlTypePrefix`,
`internal/core/audit_seal_repair.go`), so `repair-row` refuses it as it refuses every control
event.

- `prev_hash` is the lowercase hex SHA-256 of `u64be(21) || "keyorix-audit-segment" ||
  u64be(len(d)) || d || u64be(len(s)) || s || u64be(64) || r`. Here `d` is the
  `deployment_id`, `s` is the segment number in decimal, and `r` is the hex digest of the
  record. The new segment hangs off the record, not off the closed tail.
- `hash_version = 4`. The encoding is in the registry of the ADR-029 amendment: the domain tag
  `keyorix-audit-v4` as the first TLV field, then the v3 input (`prev_hash`, the v2 tail, the
  machine identity field), then two more TLV fields, `s` and `r`.
- Every later row of the segment is hash version 3. A NULL row after the genesis row is
  BROKEN, by the registry's rule "NULL after any non-NULL version".
- The genesis row is the row with the **lowest id greater than `closed.tail.id`** (F15). On
  PostgreSQL a rolled-back insert consumes a sequence value, so the genesis id need not be
  `closed.tail.id + 1`. The record cannot hold the genesis id: the genesis `prev_hash`
  depends on the record digest.
- A reclose (F9) also closes the current segment, even when that segment is intact. Every
  record therefore has exactly one genesis row, and the current segment is always the one
  after the newest record.

A row version is used, not the record alone, because the row says what it is to every chain
walker (online incremental verifier, `auditverify`, exports). No walker has to guess a
boundary from a missing link, and a walker that does not know version 4 reads it BROKEN by the
registry's "any other value is BROKEN".

### 5.3 Signature

> **Decided (D6, Andrei, 2026-12-22): the HMAC of every seal record**, under the KEK-derived
> checkpoint key, without an asymmetric signature. Every other audit artifact (checkpoint,
> high-water mark, seal, repair, verification state, published anchor) is authenticated the
> same way, and an auditor without the KEK relies on published anchors for all of them.
> Asymmetric verification is a question for the whole anchor format, not for this record
> alone.

## 6. What the verifiers report

### 6.1 Walk rules

Each rule below needs one sentence in both implementations and one golden test shared by
`internal/core` and `internal/auditverify`.

- **Segments** are read from the authenticated segment restart records. Segment 1 runs from
  the first row (or the retention anchor) to record #1's `closed.tail`. Segment k+1 runs from
  its genesis row to the next record's tail, or to the head.
- **A closed segment** is checked against its record, or against the newest record whose
  `reclosed[]` names it. Over the rows from `closed.from.id` to `closed.tail.id`:
  - the row count equals `closed.rows`;
  - the canonical bytes hash to `closed.rows_digest`;
  - the stored tail `entry_hash` equals `closed.tail`;
  - the breaks found (first 1,000 and the total) equal the record's.

  Every break is listed. This is new code in both verifiers, because today's walks stop at
  the first break.
- **Retention.** If the authenticated retention anchor's `RowID` is greater than
  `closed.tail.id`, the whole closed segment is purged. Nothing of it is checked, and the
  report says "purged by retention through #P". An anchor `RowID` that falls inside
  (`closed.from.id`, `closed.tail.id`] is BROKEN: "a purge cut into closed segment k" (§10.1
  forbids that cut).
- **Pins (F11).** A closed segment is pinned by its record alone. Checkpoint rows from before
  the segment restart are not re-verified. Anchor files given with `--anchor` or
  `--anchor-dir` that are signed under an earlier seal list are extra pins when their key is
  still held, and the report lists them.
- **The current segment** is walked from its genesis row exactly as a chain is walked today,
  with today's verdicts (accepted losses and repairs inside it included).
- **Genesis.** The genesis row is the row with the lowest id greater than `closed.tail.id`,
  and it must be version 4 and match its record (`prev_hash` and entry hash). It is BROKEN
  when:
  - a version 4 row is named by no record;
  - two records name one segment;
  - a genesis row does not match its record;
  - a record's genesis row is missing and the retention anchor does not prove it purged.

  A purge proves it purged when the anchor's `RowID` is greater than `closed.tail.id` and
  the first survivor is not that record's version 4 row (§10.1).
- **Count (F10).** After a segment restart, the certified count `chained_events` is the sum
  of `closed.rows` of every closed segment that is not purged, plus the chained rows of the
  current segment, plus the anchor's purged count. A closed segment's rows count whether or
  not they chain, because their number is fixed by the record. `closed.purged_before` lets the
  verifier check that a whole-segment purge accounts for exactly that segment's rows: the
  anchor's count must have risen by at least `closed.rows` since the record. ADR-127's
  comparison of a database with its newest anchor uses this count and is otherwise
  unchanged.
- **Timing online (F16).** Online, a change to a closed segment is found by the next full or
  rolling verification, not by the tail check. The offline verifier finds it at once.

### 6.2 Verdict per case

| Closed segment(s) | Current segment | Top-level verdict | `verify-audit` exit | CLI `audit verify` exit | Online status |
|---|---|---|---|---|---|
| as recorded, or purged whole | VALID, SEALED or REPAIRED | **RESTARTED** | 7 | 7 | `restarted` |
| as recorded, or purged whole | INDETERMINATE | INDETERMINATE | 2 | 1 (NOT PROVEN) | `not_proven` |
| as recorded, or purged whole | BROKEN | BROKEN (names the segment) | 1 | 1 | `broken` |
| changed after the segment restart, or cut by a purge | any | BROKEN ("closed segment 1 changed after segment restart #1"). Found online by the next full or rolling verification | 1 | 1 | `broken` |
| record MAC fails, genesis missing or mismatched | any | BROKEN | 1 | 1 | `broken` |
| a segment restart is unfinished (§4.4) | any | BROKEN ("segment restart #k is unfinished") | 1 | 1 | `broken` |
| verifier run without the checkpoint key | any | BROKEN ("seal records cannot be authenticated") | 1 | 1 | n/a (the server holds the key) |
| older verifier (this or any earlier main) | any | BROKEN (seal `v: 3` and hash version 4 refused) | 1 | 1 | `broken` |

Rank: `VALID < REPAIRED < SEALED < RESTARTED < INDETERMINATE < BROKEN`. A restarted chain with
accepted losses or repairs in its current segment reads RESTARTED and lists them. Exit 7 is
the same in both tools, because 6 already means "unreachable" in the CLI.

> **Decided (D3, Andrei, 2026-12-22): a new verdict `RESTARTED`**, exit 7 in both tools,
> online `restarted`, posture `chain_verified: false`, and the "no checkpoint key" row above
> (F16). `SEALED` tells a reader "some events are missing, the rest is authentic". After a
> segment restart, a whole segment is known to be tampered with and stays readable. Scripts
> that map exit 4 to "accepted loss" must not read a segment restart as one. A plain `BROKEN`
> would keep the alarm on, which the decision of 2026-12-10 ends.

### 6.3 What `verify-audit` prints for an install with a marker

```text
Verdict: RESTARTED
The audit chain was restarted: segment restart record #1, 2026-12-20T10:15:02Z, operator "<name>", approver "<name>"
  (names typed, not authenticated), host user "<os user>", recovery key generation 3.
Current segment 2: audit events #1042 through #1310 (269 events). Every check passed; checkpoint #61 certifies through #1310.
Closed segment 1: audit events #1 through #1041. BROKEN at #18 (the row was changed after it was written), as recorded; unchanged since the segment restart.
  before #18: pinned through #12 by checkpoint #3; unpinned #13 through #17
  after #18:  unpinned #19 through #1041
  further breaks recorded: none
Seal records (accepted audit losses, repaired rows and segment restarts): 1
  #1 segment restart, opens segment 2, reason "<reason>", evidence <digest>
```

The report prints, for each stretch between breaks, "pinned through #N by <source>" or
"unpinned" (F14).

`--json` gives `verdict: "RESTARTED"` and `segments[]` with `number`, `from_id`,
`through_id`, `closed`, `verdict` (a closed one reads `BROKEN`), `first_broken_id`, `pins[]`,
`unpinned[]` (id ranges), `breaks[]`, `break_count` and `purged_through`. It also gives
`seal.seals[].kind = "restart"` with `seq`, `segment`, `operator`, `approver`, `os_user`,
`host`, `recovery_key_generation`, `reason`, `evidence`, `plan`, `rollback_check` and
`lost_events`. The posture reads `chain_verified: false`. The evidence pack carries the same
`segments[]` and `seals[]` objects as `--json`.

### 6.4 The closed segment's rows in other views

> **Decided (D7, Andrei, 2026-12-22): no per-row flag, and one notice per response.** A
> per-row integrity field on every read surface would be its own design, and a reader that
> forgets the flag fails silently (the reason the repair draft rejected option C). The earlier
> argument "no worse than today" was not quite true: today the status is BROKEN while those
> rows are shown, and after a segment restart the alarm is off. So every response that returns
> audit events carries **one notice** naming the ranges of closed, broken segments, for
> example "events #1–#1041 belong to closed segment 1, BROKEN at #18 (segment restart #1,
> 2026-12-20)". That covers:
> - the `GET /api/v1/audit` list responses, as a top-level `integrity_notice` field, which the
>   web UI shows as a banner;
> - `keyorix audit logs`, as one line on stderr;
> - exports (a header line or a top-level JSON field);
> - the evidence pack.
>
> SIEM delivery is per event and carries no notice. The genesis event's description names
> the closed ranges, and SIEM receives it. A closed segment that retention purged whole is no
> longer named.

## 7. Checkpoints, anchors and the rollback witness (ADR-127, ADR-129)

- **What stops being refused.** Checkpoints (the server's periodic one and `keyorix audit
  checkpoint`), `export-checkpoint`, anchor publication, high-water and witness updates, and
  every operation that refuses on BROKEN but proceeds on SEALED. The implementation session
  lists these from the code, with a test each. `accept-loss` and `repair-row` work again for
  breaks inside the current segment only. They refuse, each with a named reason (F9, §10.2):
  - a row of a closed segment ("row #N is in closed segment k; a closed segment is never
    changed: see admin audit restart-chain");
  - the genesis row (a control event);
  - a gap that spans a closed tail and a genesis row;
  - any target while a segment restart is unfinished.
- **What is published.** Steps 2 and 3 of §4.4 publish the new checkpoint like any other.
  The checkpoint form does not change: it is bound to the seal list (count and newest digest),
  which now includes the segment restart record. Its `chained_events` is the count of §6.1.
- **Server start (ADR-127 §5.3).** The newest anchor after a segment restart is signed under
  the seal list with the record and must be found in the database, as today. Anchors from
  before the segment restart are signed under a shorter seal list that the database still
  holds. They are listed and used as extra pins for the closed segment when their key is still
  held. They are never a refusal (the `accept-loss` rule for files from before an earlier
  seal).
- **Rollback past a segment restart (F8).**
  - With an anchor directory, an anchor file or the SQLite witness: a database put back to
    before the segment restart lacks the record. Every anchor or witness signed after it is
    under a seal list the database does not hold. The server at start, `accept-loss`,
    `admin restore` and `verify-audit --anchor-dir` refuse it as a rollback (ADR-129 §5.6).
  - Without any of them (PostgreSQL without `audit.anchor_publication.dir`): the rollback is
    not detected as a rollback, but it reads the original break, BROKEN, never VALID. A second
    segment restart would then drop every row written after the first one, and only anchors
    held off the host would show it. So `restart-chain` refuses there unless
    `--no-anchor-dir-acknowledged` is given, and the record stores `rollback_check: none`
    (§4.2).
  - After `admin restore --allow-rollback` and a new segment restart: anchors bound to the
    replaced record are listed as superseded only when the new record's `anchor` field names
    one of them (the operator passes `--anchor` with the newest). Otherwise the server refuses
    to start (ADR-127 §5.3).
  - A rollback to before the break itself is option 2 of the runbook
    (`admin restore --allow-rollback`) and is unchanged.
- **SQLite witness (ADR-129).** Written in step 2 under the new seal list, and lowered by
  `lost_events` exactly as `accept-loss` lowers it.

## 8. Abuse analysis

**Key custody assumption.** The checkpoint key is derived from the KEK. Whoever can derive it
(the master passphrase, or a key provider that unwraps the KEK) can write any audit artifact:
checkpoints, seals, repairs, the verification state, and now segment restart records.
Everything below assumes the database writer does not have it. The recovery key and the two
names are a gate of the shipped command, not part of the MAC. Custody is one secret, the
passphrase (§4.1).

| Actor | Attempt | Result |
|---|---|---|
| Database writer, no key | Insert a segment restart record | MAC fails: BROKEN |
| | Insert a version 4 row, or set an existing row's version to 4 | no record names it: BROKEN |
| | Copy a record from another deployment or an older backup into the seal list | `deployment_id`, `seq`/`prev` or the MAC fail: BROKEN. A whole-database rollback is covered by §7 |
| | Delete the record and the genesis row | the new segment's rows no longer link, and every checkpoint after the segment restart is under a seal list the database lacks: BROKEN (an alarm, never VALID) |
| | Edit any column of a closed-segment row after the segment restart, with or without recomputing hashes, inside or outside the break list | `rows_digest` differs: BROKEN (F3, F5) |
| | Change rows between the plan run and `--confirm` | the plan digest differs: refused, and the new plan is printed (F6) |
| | Cut a purge into a closed segment by backdating `event_time` | the purge is capped before the segment (§10.1); an anchor inside a closed segment is BROKEN |
| | Backdate a whole closed segment so that retention removes it early | the segment is purged whole and reported as purged; the verdict stays RESTARTED (the record is never purged). The evidence copy of runbook §6 is taken before any segment restart |
| | Change one byte in a closed segment, to bring back a permanent alarm | BROKEN until a reclose (§4.3, F9): recorded, never VALID |
| | Cut the newest rows of the current segment | as today: checkpoints, high-water, witness, anchors |
| | Write a NULL-version row after the genesis | BROKEN (registry rule, §9) |
| | Roll a PostgreSQL database without an anchor directory back to before a segment restart, then wait for a second one | the second segment restart refuses without `--no-anchor-dir-acknowledged`, and the record stores `rollback_check: none` (F8) |
| Holder of a stolen admin session or API token | Restart through any route | no route exists (requirement 4) |
| Operator with the recovery key only | Restart | no record authenticates without the passphrase |
| Operator with the passphrase only, using the shipped binary | `recovery-key rotate` (no old key asked), then `restart-chain` alone with two typed names (F4) | allowed and recorded, with the recovery-key generation; the rotation event sits in the closed segment under the record's digest; RESTARTED for good. What is hidden is only **who**: names, host user and host are whatever was typed |
| Insider with passphrase and recovery key, running the shipped command | Restart to end an alarm | allowed and recorded: operator, approver, host user, host, recovery-key generation, reason and evidence digest are in the MAC'd record. The genesis event is in the chain, and SIEM receives it. Every report reads RESTARTED for the life of the deployment. The published anchor's seal list counts one more record, so an off-host anchor directory shows that a segment restart happened and when |
| | Choose a segment restart where a repair was possible | requires `--no-original-available N` for that row, and the record stores the pinned original (F7) |
| Holder of the checkpoint key with own code | Write a segment restart record without the recovery key or with invented names | possible: the names and the host user are what the writer typed. The same holds today for seals and repairs |
| | Tamper, then restart to hide it | the tampering is in the closed segment's recorded breaks; the deployment reads RESTARTED for good; anchors published before the segment restart still certify the old heads |
| | Rewrite the whole chain and re-sign everything to read VALID | possible today without any segment restart (ADR-029); only anchors held off the host (ADR-127, write-once media) detect it. The segment restart adds no capability a key holder lacks |

## 9. One versioning mechanism with hash v3

- **Shared mechanism.** The row column `audit_events.hash_version` and the **version
  registry** of the ADR-029 amendment (accepted 2026-12-22). This ADR does not restate the
  registry; it uses entry 4 (segment genesis, §5.2). One registry in the store and in
  `auditverify` maps a version to its encoder and its `prev_hash` rule, golden-tested byte
  for byte between the two.
- **The NULL rule.** "A NULL row after the first row with any non-NULL version is BROKEN" is
  in the ADR-029 amendment, and so is "a version value is never reused". A closed segment may
  consist only of NULL rows. Its successor's genesis row (4) is then the first non-NULL row,
  and the rule holds.
- **Downgrade by editing `hash_version`.**
  - 3 → NULL: the legacy trial does not reproduce a hash made with the v3 domain tag, so
    BROKEN.
  - NULL → 3: the same in reverse.
  - Any row → 4: no record names it, so BROKEN.
  - 4 → 3 on the genesis row: the tag and the `prev_hash` rule differ, so BROKEN.
  - In a closed segment, any edit of `hash_version` changes `rows_digest`.

> **Decided (D4, Andrei, 2026-12-22): hash v3 first**, with the ADR-029 amendment accepted
> before this ADR and holding the version registry (F13). The version 4 encoding is defined
> over the v3 input, and a new segment forbids NULL rows, which only makes sense once every
> new row is v3. The number 4 and the widened NULL rule are reserved in ADR-029 now, so the
> two texts cannot disagree about "v4". Both are blocked by the same owner of the append path,
> so the other order would gain no time.

**Pre-1.0 breaking changes used here** (no customers yet):
- an older binary reads a restarted chain BROKEN;
- there is no downgrade after a segment restart (no compatibility reader for seal `v: 3` or
  hash version 4 in older verifiers);
- after a genesis row, every row must carry a version (no NULL legacy rows in a new segment).

Nothing else breaks: chains without a segment restart verify as they do under hash v3.

## 10. Migration, compatibility and the state table

### 10.1 Migration and compatibility

- **Schema.** None beyond hash v3's column. The record lives in the existing `audit_seals`
  metadata row; the genesis is an `audit_events` row. PostgreSQL and SQLite are the same.
- **Writing the genesis.** A store method appends one row with an explicit `prev_hash` and
  `hash_version = 4`, in the same transaction as the record and under the chain lock
  (PostgreSQL advisory lock, SQLite writer lock). It must not go through the ADR-131 (4b)
  single-statement path, which reads the head and links to it. After the genesis, the flusher
  links to the genesis row as to any head. A segment restart is one sequential segment after
  another. It is not ADR-131 option (3) (several concurrent chains), which stays rejected.
- **Replicas.** Every server is stopped for the segment restart. Before any of them starts
  again, every replica runs a binary that knows version 4. A binary that knows only v3 does
  not start: schema-epoch floor 16 refuses it. Without the floor it read the record as
  malformed and saved a sticky seal-record discontinuity into the shared verification state,
  so every replica read BROKEN, not only that one (#6027 F5, AUDIT-V5-ROLLING-1).

> **Decided (D5, Andrei, 2026-12-22): normal retention and legal hold, with the purge rules
> below (F1).** ADR-132 keeps legal-hold semantics unchanged. An operator who needs the closed
> segment kept places a legal hold, and the evidence copy of runbook section 6 is taken before
> any segment restart. An implicit hold would have added a second hold mechanism. As first
> drafted ("normal rules"), a restarted deployment would read BROKEN for good once retention
> reached its genesis row, so the rules below are part of the decision.

**Retention (ADR-132) of restarted deployments:**

1. **A closed segment is purged whole or not at all.** If a purge's id prefix would end
   inside a closed segment (at or after `closed.from.id` and before `closed.tail.id`),
   `PurgeAuditLogs` caps the prefix just before that segment's first surviving row. The
   segment goes once its tail row falls under the cutoff. Reason: `rows_digest` covers every
   row, so a partial purge would leave a remainder that nothing can check. The delay is
   bounded: the tail row is at most as old as the segment restart.
2. **A purge may pass the tail and the genesis row.** A record whose genesis row is below the
   authenticated retention anchor's `RowID` needs no surviving genesis row. `readAuditSeals`
   already applies this rule to the in-chain events of seal records.
3. **When the first survivor is a genesis row**, the ordinary anchor stores that row's stored,
   segment-derived `prev_hash` and its `entry_hash`. `DeleteAuditLogsBefore` already does this
   for any first survivor whose `prev_hash` is not the genesis constant, so no new anchor form
   is needed. The verifier also checks that survivor against its record.
4. **A purge that empties the table** keeps the #4351 restart anchor. The next row is
   version 3 and links to the genesis constant. The current segment's number is the newest
   record's `segment`. The verdict stays RESTARTED, because records are never purged.
5. **Counts.** A whole-segment purge raises the anchor's cumulative count by that segment's
   `closed.rows`, and the verifier checks it against `closed.purged_before` (§6.1).
6. **While a segment restart is unfinished**, the purge refuses. As built: `PurgeAuditLogs`
   checks first (`refuseWhileAuditRestartUnfinished`, `ErrAuditRestartUnfinished`; HTTP 409 on
   `POST /api/v1/admin/jobs/purge-audit-logs`), naming `admin audit restart-chain --resume-seal
   <digest>`, and deletes nothing. That endpoint is the only caller of `PurgeAuditLogs` today (a
   scheduled purge is an external job calling it); there is no `admin audit purge` command and no
   partition drop.
7. **On a BROKEN chain** (never restarted, current segment broken, or a closed segment
   changed), the purge still runs (retention is a legal duty), but it cannot remove the
   break (#5926, option (a)). Inside its transaction, before the delete, the purge walks
   from the previous authenticated retention anchor through the first row it keeps. If that
   walk breaks in the removed rows, or at the link from the last removed row to the first
   kept one, the anchor the purge signs records the break: layout v4,
   `purged_break = {first broken id, kind link|row, purges}`. This also covers rows whose
   `event_time` was backdated into the window, because `event_time` is hashed. A break that
   stays in a kept row is left to the walk.
   - Later purges carry the break forward. `purges` grows only when a later purge removes a
     new break.
   - `rotate-kek` and `migrate-provider` re-sign the anchor with it.
   - While an authenticated anchor carries the break, neither verifier reports VALID (or
     RESTARTED). The online full walk, the incremental tail check (the API) and
     `admin verify-audit`, with or without a published anchor, all read BROKEN at the first
     broken id, with the same reason text.
   - A binary from before v4 cannot parse the anchor. It ignores it and reads BROKEN from
     genesis. The one exception: when every row was purged and no checkpoint was ever
     written, it reads VALID online and INDETERMINATE offline, the same verdict it gave
     before the fix.
   - The way out is a segment restart, not another purge. Session 4 defines how a segment
     restart takes up the break that the anchor carries. As built: a chain with a restart record is
     walked from the genesis row of its current segment and the anchor's purged break is not
     applied again there (`internal/core/audit_seal_restart.go:225-227`); without a restart the
     verdict stays BROKEN.
8. Partition `DETACH`/`DROP` (ADR-132 step 2) is the same purge and follows the same rules.

- **Backup and restore.** `admin backup` copies the seal row and every row. `admin restore`
  runs `verify-audit`, and it must accept RESTARTED as it accepts SEALED (a code change, with
  a test), printing the verdict. Restoring an archive from before the segment restart onto a
  deployment whose anchors are from after it is refused without `--allow-rollback` (ADR-129
  §5.4), and then reads the original break (§7 for the second segment restart that follows).
- **Key changes.** `rotate-kek` and `migrate-provider` carry the record over as they carry
  seals and repairs: re-MAC under the new key inside the signed key transition. The record
  digest is over the payload only, so the genesis `prev_hash` and the checkpoint binding
  survive the re-MAC. Both commands refuse while a segment restart is unfinished.
  `internal/core/audit_seal_key_change.go` handles an unfinished `accept-loss` across a key
  change. A refusal is simpler for the segment restart, and the resume is one command away.
- **ADR-112 Amendment 9.** A segment restart ends a standing alarm, so it is in the
  fail-closed class. Its audit row (the genesis row) is written in the record's own
  transaction, so the record cannot exist without it.

### 10.2 State table

Every state and event has exactly one result. Where completing the operation would need a
rule this ADR does not define, the result is a refusal with a named reason.

**States.**

| State | Meaning | Verdict |
|---|---|---|
| S0 | no segment restart, chain intact | VALID, SEALED or REPAIRED |
| S1 | no segment restart, chain broken | BROKEN (or INDETERMINATE) |
| S2 | a segment restart is **unfinished**: record and genesis committed, but a checkpoint, the high-water mark, the witness or the verification state is still under the older seal list (§4.4) | BROKEN ("unfinished") |
| S3 | restarted, every closed segment as recorded or purged whole, current segment intact | RESTARTED |
| S4 | restarted, current segment broken (closed segments as recorded) | BROKEN |
| S5 | restarted, a closed segment changed after its record, or cut by a purge | BROKEN |
| S6 | a segment restart record does not authenticate, or a genesis row is missing or does not match its record | BROKEN |

**Events.**

| # | State | Event | Result | State after |
|---|---|---|---|---|
| 1 | S0 | `restart-chain` (plan or confirm) | refused: "nothing to restart" | S0 |
| 2 | S1 | `restart-chain` plan | plan and digest printed, nothing written | S1 |
| 3 | S1 | `restart-chain --confirm` with the current plan digest | record and genesis, then steps 2 to 4 of §4.4 | S3 |
| 4 | S1 | `--confirm` with a stale plan digest, or a first broken id that differs | refused; the new plan is printed | S1 |
| 5 | S1 | `restart-chain` when `accept-loss` or `repair-row` takes every break | refused, names the command | S1 |
| 6 | S1 | `restart-chain` with a modified row whose original is pinned, without `--no-original-available` for it | refused, names `repair-row` and the row | S1 |
| 7 | S1 | `restart-chain` with an `unknown_version` break newer than this binary | refused: "upgrade first" | S1 |
| 8 | S1 | `restart-chain` with no anchor directory, anchor file or witness, without `--no-anchor-dir-acknowledged` | refused | S1 |
| 9 | S1 | crash or error before the transaction of step 1 commits | nothing written | S1 |
| 10 | S1 | crash or error after step 1, before or during step 2 or step 4 | record and genesis exist | S2 |
| 11 | S1 | anchor publication (step 3) fails | WARNING; the command completes | S3 |
| 12 | S2 | `restart-chain --resume-seal <digest>`, new segment walks cleanly | steps 2 to 4 over the current head, rows appended in between certified | S3 |
| 13 | S2 | `--resume-seal` with a wrong digest, or the record does not authenticate | refused | S2 (or S6) |
| 14 | S2 | `--resume-seal` when the new segment is broken (a row appended in between changed) | refused: "segment k is broken: run restart-chain" | S2 |
| 15 | S2 | `restart-chain` (new record) when the new segment is broken | allowed: a record over the unfinished one closes segment k as found; the unfinished record's binding is superseded by the new seal list | S3 |
| 16 | S2 | `restart-chain` when the new segment is intact | refused: "run --resume-seal" | S2 |
| 17 | S2 | server start | starts, reads BROKEN, appends rows, takes no checkpoint | S2 |
| 18 | S2 | `accept-loss`, `repair-row` | refused: "segment restart #k is unfinished" | S2 |
| 19 | S2 | retention purge (scheduled or `admin audit purge`), partition drop | refused: "segment restart #k is unfinished" | S2 |
| 20 | S2 | `rotate-kek`, `migrate-provider` | refused: "segment restart #k is unfinished" | S2 |
| 21 | S2 | `admin backup` | allowed; the archive restores to S2 | S2 |
| 22 | S3 | `restart-chain` | refused: "nothing to restart" | S3 |
| 23 | S3 | server start on a binary that knows version 4 | starts; checkpoints resume | S3 |
| 24 | S3 | server start or `verify-audit` on an older binary | reads BROKEN (seal `v: 3`, hash version 4); takes no checkpoint | S3 (read as BROKEN) |
| 25 | S3 | `accept-loss` or `repair-row` on a target in the current segment | as today | S3 |
| 26 | S3 | `accept-loss` or `repair-row` on a closed-segment row, the genesis row, or a gap across a closed tail and a genesis row | refused, named reason (§7) | S3 |
| 27 | S3 | retention purge whose prefix ends inside a closed segment | capped before that segment (§10.1 rule 1) | S3 |
| 28 | S3 | retention purge past a closed tail and its genesis row | allowed; anchor count rises by `closed.rows` | S3 |
| 29 | S3 | retention purge that leaves a genesis row first | allowed; ordinary anchor with the derived `prev_hash` | S3 |
| 30 | S3 | retention purge that empties the table | allowed; #4351 restart anchor; next row v3 off the genesis constant | S3 |
| 31 | S3 | `admin backup` | allowed | S3 |
| 32 | S3 | `admin restore` of an archive in S3 | accepted, prints RESTARTED | S3 |
| 33 | S3 | `admin restore` of an archive from before the segment restart, anchors from after it | refused as a rollback without `--allow-rollback`; with it, S1 | S3 or S1 |
| 34 | S3 | `rotate-kek`, `migrate-provider` | record re-MAC'd in the key transition; digest, genesis and checkpoint binding unchanged | S3 |
| 35 | S3 | a row of the current segment is changed or cut | BROKEN as today | S4 |
| 36 | S3 | a row of a closed segment is edited, inserted or deleted | BROKEN at the next full or rolling verification online, at once offline | S5 |
| 37 | S3 | the record or the genesis row is edited or deleted | BROKEN | S6 |
| 38 | any | `verify-audit` without the checkpoint key | BROKEN: "seal records cannot be authenticated" | unchanged |
| 39 | S4 | `accept-loss` or `repair-row` takes every break of the current segment | allowed | S3 |
| 40 | S4 | `restart-chain` | allowed (rows 2 to 11, with segment k+1) | S3 |
| 41 | S4, S5, S1 | retention purge | runs; the break is kept in the signed retention anchor (v4 `purged_break`, §10.1 rule 7, #5926) and the verdict stays BROKEN | S4, S5 or S1, BROKEN |
| 42 | S5 | `restart-chain` | a reclose (F9): `reclosed[]` records the changed segment as found and the current segment is closed too | S3 |
| 43 | S5 | `accept-loss` or `repair-row` on the changed closed segment | refused (§7) | S5 |
| 44 | S6 | `restart-chain`, `--resume-seal`, `accept-loss`, `repair-row`, purge, key change | refused: "a segment restart record is altered: restore a backup" (runbook option 2) | S6 |
| 45 | S6 | `admin restore --allow-rollback` of a good archive | as any restore | the archive's state |

Row 15 is the only place a segment restart is taken over an unfinished one. Without it a
deployment with a broken new segment in S2 could neither resume (row 14) nor restart (row
16). The superseded record stays in the seal list and its genesis row in the closed segment.

## 11. Red-first tests and the sessions to build it

Every test runs on SQLite and PostgreSQL (`kpg`; `closures-pg` in CI) unless it is pure
encoding. Each one fails on main before its code exists. When the red is compile-only (a new
symbol), the PR says so. The review findings F1, F2, F3, F6, F9 and F10 each have at least
one test whose red is behavioural: it is written against the code of the session before and
shows the wrong result there.

**Format and walk (AUDIT-RESTART-FORMAT-1).**

| Test | Package | Finding | Shows |
|---|---|---|---|
| `TestHashV4_GoldenBytes_StoreEqualsAuditverify` | `internal/auditverify` | F13 | the v4 encoder and the genesis derivation match byte for byte |
| `TestHashVersion_Registry_UnknownAndReservedBroken` (1, 2, 5, 6, 0, -1) | `internal/auditverify` | F13 | the registry's "any other value" rule |
| `TestHashVersion_NullAfterGenesis_Broken` | `internal/auditverify` | F13 | the widened monotonic rule |
| `TestParseSeals_RestartV3_OlderParserRefuses` | `internal/auditverify` | | an older reader reads BROKEN |
| `TestCanonRowV1_CoversEveryColumn` (reflection over the model) | `internal/auditverify` | F5 | a new column fails until `canon` is bumped |
| `TestRestart_UnhashedColumnEditedInClosedSegment_Broken` (`request_id`, `machine_identity_id` on a NULL row) | `internal/auditverify`, `internal/core` | F5 | every column is committed |
| `TestRestart_RowInBreakListRewrittenAfterRestart_Broken` | `internal/auditverify`, `internal/core` | F3 | a listed row recomputed and rewritten reads BROKEN |
| `TestRestart_RowPastBreak1000RewrittenAfterRestart_Broken` | `internal/auditverify` | F3 | no unchecked span past entry 1,000 |
| `TestRestart_ClosedSegmentRowInsertedOrDeleted_Broken` | `internal/auditverify` | F3 | `closed.rows` and `rows_digest` |
| `TestRestart_GenesisIsLowestIDAfterTail_IDGap_Restarted` | `internal/auditverify` | F15 | a PostgreSQL id gap between tail and genesis |
| `TestRestart_RowBetweenTailAndGenesis_Broken` | `internal/auditverify` | F15 | walk rule |
| `TestRestart_ForgedRecordNoKey_Broken`, `..._Version4RowWithoutRecord_Broken`, `..._RecordFromOtherDeployment_Broken`, `..._RecordAndGenesisDeleted_Broken` | `internal/auditverify`, `internal/core` | | §8 rows without the key |
| `TestRestart_VerifyWithoutCheckpointKey_BrokenExit1` | `internal/auditverify` | F16 | the D3 row |
| `TestRestart_BreakInCurrentSegment_Broken`, `..._AcceptLossInCurrentSegment_Restarted` | `internal/auditverify` | | per-segment verdicts |
| `TestRestart_EveryBreakListed` (three breaks of three kinds) | `internal/auditverify`, `internal/core` | F14 | both walks go past the first break |
| `TestRestart_LostRowsLowerHighWaterAndWitness` | `internal/core` | F10 | `lost_events`, the count of §6.1, the high-water mark and the witness |
| `TestRestart_CountAfterWholeSegmentPurge_Matches` | `internal/core`, `internal/auditverify` | F10 | `closed.purged_before` check |
| `TestDifferential_RestartSeal` (core against `auditverify` over seeded databases) | `internal/auditverify` | | the two implementations agree |

**Retention (AUDIT-RESTART-FORMAT-1 for the verifier, AUDIT-RESTART-CMD-1 for the cap).**

| Test | Package | Finding | Shows |
|---|---|---|---|
| `TestRestart_PurgeThroughGenesis_StaysRestarted` | `internal/core` | F1 | rule 2: a purged genesis row is not required |
| `TestRestart_PurgeCappedAtClosedSegment` | `internal/core` | F1 | rule 1: the cap |
| `TestRestart_PurgeCutIntoClosedSegment_Broken` (anchor written by hand inside the segment) | `internal/auditverify` | F1 | a cut is BROKEN |
| `TestRestart_PurgeLeavesGenesisFirst_OrdinaryAnchor` | `internal/core`, `internal/storage/store` | F1 | rule 3: no new anchor form |
| `TestRestart_PurgeEmptiesTable_StaysRestarted` | `internal/core` | F1 | rule 4 |
| `TestRestart_PurgeWhileUnfinished_Refused`, `TestAuditPurge_WhileRestartUnfinished_Refused` | `internal/core`, `server/admin` | | rule 6 |

**Command (AUDIT-RESTART-CMD-1).**

| Test | Package | Finding | Shows |
|---|---|---|---|
| `TestRestartChain_ModifiedRowNoOriginal_Restarted` (UPDATE row 18, segment restart, full verification twice, server restart) | `internal/core`, `server/admin` | | RESTARTED, exit 7, never VALID; checkpoints resume |
| `TestRestartChain_RecordAndGenesisOneTransaction_CrashLeavesNeither` (fault after the record insert) | `internal/core`, `internal/storage/store` | F2 | step 1 is one transaction |
| `TestRestartChain_ServerAppendsWhileUnfinished_ResumeCompletes` | `internal/core` | F2 | rows appended in S2 are certified by `--resume-seal` |
| `TestRestartChain_CrashAtEachStep_ReadsBrokenThenResumes` | `internal/core` | F2 | §4.4 order, rows 9 to 12 of §10.2 |
| `TestRestartChain_UnfinishedWithBrokenNewSegment_RestartAllowed` | `internal/core` | | §10.2 row 15 |
| `TestRestartChain_ConfirmWithStalePlanDigest_Refused` (a row changed between plan and confirm) | `server/admin`, `internal/core` | F6 | the plan digest |
| `TestRestartChain_PinnedOriginal_RequiresNoOriginalAvailable` | `internal/core` | F7 | the repairable notice and refusal |
| `TestRestartChain_NoAnchorSource_RequiresAcknowledgement` | `server/admin` | F8 | `rollback_check: none` |
| `TestRestartChain_RollbackPastRestart_AnchorDirRefuses` | `server/admin` | F8 | §7 |
| `TestRestartChain_ClosedSegmentChangedAfterRestart_RecloseRestarts` | `internal/core`, `internal/auditverify` | F9 | `reclosed[]`; BROKEN before, RESTARTED after |
| `TestAcceptLoss_ClosedSegmentRow_Refused`, `TestRepairRow_ClosedSegmentRow_Refused`, `TestRepairRow_GenesisRow_Refused`, `TestAcceptLoss_GapAcrossTailAndGenesis_Refused` | `internal/core` | F9 | the refusals of §7 |
| `TestRestartChain_NewerUnknownVersion_RefusedUpgradeFirst` | `internal/core` | F12 | the guard of D2 |
| `TestRestartChain_RecordsRecoveryKeyGeneration` (rotate, then segment restart) | `server/admin` | F4 | the generation in the record and the report |
| `TestRestartChain_RefusedWhenAcceptLossOrRepairTakesIt` | `internal/core` | | requirement 6 |
| `TestRestartChain_RefusesValidSealedRepairedIndeterminate` | `internal/core` | | nothing to restart |
| `TestRestartChain_ExpectFirstBrokenIDMismatch_Refused` | `server/admin` | | stale-report guard |
| `TestRestartChain_RequiresRecoveryKeyAndTwoNames` | `server/admin` | | §4.1 |
| `TestRestartChain_NoOnlineRoute` | `server/admin` | | requirement 4 |
| `TestRotateKEK_WhileRestartUnfinished_Refused`, `TestMigrateProvider_WhileRestartUnfinished_Refused` (built in `server/admin`, through the real commands), `TestRestart_KeyTransitionWhileUnfinished_Refused` (`internal/core`) | `server/admin`, `internal/core` | | §10.1 key changes |
| `TestRestartChain_CarriedOverRotateKEK` | `internal/encryptionops` | | key changes |
| `TestRestore_AcceptsRestartedArchive` | `server/admin` | | backup and restore |
| `TestAuditVerify_RestartedExit7` | `cli/cmd` | | CLI exit and text |
| a segment restart drill next to `scripts/drills/repair-row.sh` | both backends | | the operator path with the real binaries |

**Notice (AUDIT-RESTART-NOTICE-1).** `TestAuditList_ClosedSegmentNotice` (`server/http`),
`TestAuditLogs_ClosedSegmentNoticeOnStderr` (`cli/cmd`), `TestEvidencePack_CarriesSegments`
(`internal/core`), `TestAuditExport_ClosedSegmentNotice`, and a web unit test for the banner.

New invariants with the implementation (as `INVARIANTS.d/` fragments):
- a restarted chain is never valid;
- a closed segment is committed byte for byte by its record;
- a version 4 row exists only with its record, and the two are written in one transaction;
- the genesis is never written through the server's append path;
- a purge never ends inside a closed segment.

**Sessions, in order.** Each is one PR based on main.

1. **AUDIT-HASH-MACHINE-ID-1 re-run** (Opus): hash v3 and the version registry of the ADR-029
   amendment, after #5448 and OPT-AUDIT-RT-1 free the append path. Everything below depends on
   it.
2. **#5926 fix** (Opus): a purge on a BROKEN chain must not bring the verdict back to VALID.
   It is independent of this ADR and can run in parallel with session 1. It must land before
   session 4, because rule 7 of §10.1 uses its result. (Done: #5926 is closed, the v4
   retention anchor with `purged_break` is on main.)
3. **AUDIT-RESTART-FORMAT-1** (Opus):
   - registry entry 4, the genesis derivation, canonical row bytes v1;
   - seal `v: 3` kind `restart` in `internal/core` and `internal/auditverify`;
   - the walk rules, enumeration of every break in both walks, the count;
   - the verifier's retention rules and the RESTARTED verdict;
   - golden and differential tests.

   No command.
4. **AUDIT-RESTART-CMD-1** (Opus):
   - the planner and writer in `internal/core`: plan digest, the F7 and F12 guards,
     `reclosed[]`;
   - the store's one-transaction append of record and genesis;
   - `admin audit restart-chain` with `--resume-seal`;
   - the purge cap and the refusals while unfinished;
   - the verification state, the online status, restore acceptance, key-change carry-over and
     refusal;
   - the drill.

   Coordinate the store part with the audit write path owner. The CLI exit code needs the
   `cli/` owner (CLI-UX-2) or its own small PR.
5. **AUDIT-RESTART-NOTICE-1** (Sonnet, Opus review): the D7 notice on the API list, the web
   banner, `keyorix audit logs`, exports and the evidence pack.
6. **AUDIT-RESTART-DOCS-1** (Sonnet, Opus review): runbook, known limitations, pilot gaps,
   the metric label (`kind="restart"`, the observability owner), an `upgrading.d` note.
   Container and Kubernetes checks wait for the e2e VM.

**As built (2026-12-26).** Sessions 2 to 5 are on `main`: the command
(`server/admin/audit_restart_chain.go`, #6024): plan, `--confirm --plan <digest>`, `--resume-seal`
and the `RESTARTED` verdict with exit 7 in `admin verify-audit`. `keyorix audit verify` prints
`RESTARTED` but exits 1 (`cli/cmd/audit.go:223-226`: the CLI's codes stop at 6), so D3's "exit 7
in both tools" is not yet true. The drill `scripts/drills/restart-chain.sh` exists. It used to
exit 77 (`BLOCKED`) because the plan step refused a server-written trail as "not bound to a
deployment id"; since #6065 the server mints the id on its first start and the drill treats that
refusal as a failure. No passing run of the drill is recorded in this document. The `kind="restart"` metric label exists
(`internal/core/audit_verify_metrics.go:186`).

**As built: the deployment id mint and its open limits (#6065, #6284, #6308).** The server mints
the deployment id inside one transaction that writes the id row, the `system.audit_deployment_bound`
marker and the re-signed checkpoint, high-water mark, retention anchor and verification state
(`internal/core/audit_deployment_mint.go:16`, `mintAuditDeploymentLocked` at `:300`). The mint signs
all of them under the candidate id explicitly, and the process takes that id only after the
transaction commits, or after a lost acknowledgement is proven to have hidden a commit
(`settle`, `:359-372`; `auditSealMu` is held from the transaction's last statement until `settle`,
so a purge that the marker append held back on PostgreSQL waits and then signs under the committed
id). Before #6308 the process took the id before the commit, and a retention purge in the same
process in that window could sign the anchor under an id that rolled back (the trail read
BROKEN). A process that has no id yet adopts the row only after comparing it with the newest
binding marker (`adoptAuditDeploymentID` and `auditDeploymentMarkerProblem`, `:96` and `:135`).
Two limits remain; both fail closed:

- **L1, cross-replica reverse race (stated limitation).** A retention purge on a replica that is
  still unbound writes a v2 retention anchor after another replica's mint has committed. The purge
  does not take the checkpoint lock (`internal/core/audit_deployment_mint.go:307-308`) and signs
  the anchor under the binding it holds (`persistAuditRetentionAnchor`,
  `internal/core/audit_retention_anchor.go:401`). The trail then carries a v2 anchor while
  bound and reads BROKEN until the next purge or checkpoint re-signs it. #6308 leaves it
  unchanged ("cross-replica reverse race (L1)", PostgreSQL, "unchanged, out of scope").
- **L3, no marker to compare (OPEN, decision pending).** When retention has purged the binding
  marker, or a row was written outside the mint, `auditDeploymentMarkerProblem` has nothing to
  compare the row with and the row is adopted as before
  (`internal/core/audit_deployment_mint.go:130-134`); only the offline verifier then holds the
  artifacts to the row. Keeping the marker id outside the purgeable chain would close it. That
  is a decision on this ADR and has not been taken; this text does not take it.

**As built: the refusals of session 4 (RESTART-UNFINISHED-GUARD-1, 2026-12-25).** While a restart
is unfinished, the audit purge, `rotate-kek` and `migrate-provider` refuse before they write
anything, naming `admin audit restart-chain --resume-seal <digest>` (§10.1 rule 6, §10.2 rows 19
and 20). The key changes refuse in core's `PrepareAuditKeyTransition`, which both commands run
before any key file is written, so `dek.key`, `kek.salt` and the config stay unchanged and no
backup is left. Tests: the rule 6 and key-change rows of the tables above, on SQLite and
PostgreSQL (`server/admin`). The static guard `TestAuditRestartUnfinished_*`
(`internal/core/guards`) fails when a new core function removes or rewrites audit rows, or builds a
key transition, without the check; when code outside core removes audit rows; and when a KEK change
outside `internal/encryption` skips the audit prepare. The chain re-encoding
(`MigrateAuditChainEncoding`) is exempt: its pre-flight refuses the break every restarted chain
holds (`TestRestart_ChainReencodeWhileUnfinished_RefusedByPreflight`).

## 12. Docs that change when it is built

- [Runbook](operator/audit-chain-break-runbook.md):
  - a section 3d for RESTARTED, next to 3b and 3c;
  - section 7 gains option 5 (the segment restart), with the command, the plan, the plan
    digest and the custody note of §4.1;
  - section 8's bullet "A modified row with no surviving copy ... stays BROKEN" becomes the
    segment restart, and so does the bullet "verification state discontinuity ... cannot be
    accepted" (D2);
  - a note for the unfinished state and `--resume-seal`.
- [Known limitations](operator/known-limitations.md), "No restart after a break caused by a
  modified row": the remaining "still stays BROKEN" sentence is replaced by the segment
  restart and its proof. New lines:
  - a restarted deployment is never valid again and cannot run an older binary;
  - the names in the record are typed, not authenticated (§4.1).
- [Pilot runbook gaps](operator/pilot-runbook-gaps.md) row 5c: the no-original case becomes
  "works", with the drill and the tests.
- An `upgrading.d` note: exit 7, the new verdict and status, and upgrade every replica before
  the first start after a segment restart.

As built, these documents describe the command, the verdict and the notice as on `main` and not in
v0.97.0 or earlier; they say what is not built (exit 7 in `keyorix audit verify`) and what the drill still waits for.

## 13. Decisions (Andrei, 2026-12-22)

All seven were accepted as option (a), with the changes below. The reasons are in the
sections named.

| # | Question | Decision | Reason |
|---|---|---|---|
| D1 | Who may run a segment restart | Offline only: exclusive lock, passphrase, recovery key, two typed names. Custody is **one** secret, the passphrase. The recovery key is a ceremony that can be replaced on the host without the old key. The record stores the recovery-key generation. Real two-person control is future work (§14) | A token or session must never end an alarm; claiming two-person control the code does not enforce would mislead (§4.1) |
| D2 | Which breaks | Every standing break that `accept-loss` and `repair-row` refuse, with three guards: the plan digest (F6), the notice and refusal when a repair is still possible (F7), the refusal of rows written by a newer binary (F12) | One mechanism for every permanent alarm, without letting the wide scope record unseen changes, replace a possible repair or freeze newer valid rows (§4.3) |
| D3 | Verdict | New `RESTARTED`, exit 7 in both tools, online `restarted`; a verification without the checkpoint key reads BROKEN, exit 1 (F16) | `SEALED` means "the rest is authentic", which a closed segment is not; 6 is taken in the CLI (§6.2) |
| D4 | Landing order | Hash v3 first. The ADR-029 amendment is accepted first and holds the version registry, with 4 reserved for the genesis row (F13) | Version 4 is defined over the v3 input, and both texts must agree on what "v4" means (§9) |
| D5 | Retention of a closed segment | Normal retention and legal hold, with the purge rules of §10.1 (F1): a closed segment goes whole or not at all, a purge may pass a genesis row, an emptied table stays RESTARTED | Without these rules, retention would turn a restarted deployment BROKEN for good or make the closed segment uncheckable (§10.1) |
| D6 | Marker authentication | The HMAC of every seal record, no asymmetric signature | Every other audit artifact is authenticated the same way (§5.3) |
| D7 | Read views | No per-row flag. One notice per response naming the ranges of closed, broken segments | Once the alarm is off, a reader of those rows must still be told, without a per-row field every surface would have to carry (§6.4) |

Decided in this revision without a separate question to Andrei (they follow from D1 to D7 or
from the review), listed so that they can be reviewed:

- canonical row bytes v1 cover every column, and one `rows_digest` covers every row of the
  closed segment (F3, F5);
- a closed segment is purged whole or not at all (needed by F3 under D5);
- a reclose (F9) also closes the current segment, so that every record has exactly one
  genesis row;
- in the unfinished state, a segment restart is allowed when the new segment is broken
  (§10.2 row 15);
- purge, `rotate-kek` and `migrate-provider` refuse while a segment restart is unfinished;
- the #5926 fix is its own session and lands before the command (it has landed: v4 anchor);
- the D7 notice covers the API list, the web banner, `keyorix audit logs`, exports and the
  evidence pack, not SIEM delivery.

## 14. Future work

- **Real two-person control** (D1). Not designed now; to be opened when a customer asks.
  Two directions, from the review (F4):
  1. `restart-chain` and `repair-row` refuse when the recovery key was rotated after the
     newest pin (or within a set time before the command), so that a rotation by the same
     person cannot stand in for a second holder.
  2. The record carries a second MAC under a key derived from the recovery key, so that the
     record does not authenticate without it. Rotating the recovery key would then need the
     old key or a witnessed ceremony.

  Either one needs its own ADR, because it changes `admin recovery-key rotate`.
- **Asymmetric verification of audit artifacts** for auditors without the KEK (D6). That is a
  question for the whole anchor format, not for this record.
