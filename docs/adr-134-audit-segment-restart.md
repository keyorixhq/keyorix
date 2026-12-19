# ADR-134: Restarting the audit chain after a break with a signed segment marker

**Status:** Proposed (2026-12-18). Andrei decided on 2026-12-10 to build this ("do it",
#4824); the design choices marked **Decision for Andrei** below are still open. Nothing is
built.
**Date:** 2026-12-18
**Related:** ADR-029 and its Proposed hash-v3 amendment (the row `hash_version` this ADR
extends), ADR-092, ADR-112 Amendment 9, ADR-127 (published anchors), ADR-129 (witness for
`admin restore` and `accept-loss`), ADR-131 (append scaling), ADR-132 (retention
partitioning), the [modified-row repair draft](adr-draft-audit-modified-row-repair.md)
(built as `admin audit repair-row`), [runbook](operator/audit-chain-break-runbook.md)
sections 7 and 8, issue #4824.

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

## 2. Facts (main at `19ae8f0a6`, 2026-12-18, read in the code)

- Verdicts and exit codes of `keyorix-server admin verify-audit`
  (`internal/auditverify/verify.go`, `Result.ExitCode`): `VALID` 0, `BROKEN` 1,
  `INDETERMINATE` 2, `SEALED` 4, `REPAIRED` 5; 3 is "no result" (the command failed). Rank
  `VALID < REPAIRED < SEALED < INDETERMINATE < BROKEN`. `keyorix audit verify` (CLI) uses 4
  and 5 for the same verdicts (`cli/cmd/audit.go`); in the CLI 6 already means "server
  unreachable" (`cli/cmd/exitcodes.go`).
- Seal records live in the `audit_seals` metadata row: one line per record,
  `aseal-v1 \x1f base64(payload) \x1f kid \x1f mac`, MAC = HMAC-SHA256 under the KEK-derived
  checkpoint key over `"auditseal-v1\x00" + kid + "\x00" + payload`
  (`internal/auditverify/seal.go`, `internal/core/audit_seal.go`). Records chain by `seq` and
  `prev` (digest of the previous payload). `v: 1` is an accepted loss, `v: 2` kind `repair`.
  `ParseSeals` refuses every other `v`, so an older reader reads a newer record as BROKEN.
- Checkpoints and the high-water mark are bound to the seal list: canonical form v2 carries
  the seal count and the newest seal's digest, v3 adds the deployment id
  (`internal/auditverify/checkpoint.go`). A checkpoint written under one seal list does not
  authenticate under another. (Checkpoint canonical "v3" is not row hash version 3; this ADR
  says "checkpoint form" for the former and "hash version" for the latter.)
- The row hash is unkeyed (`internal/auditverify/hash.go`). The verifier tries the v2 TLV and
  the pre-#1452 encodings on every row; nothing in the row says which it is. The hash-v3
  amendment of ADR-029 (Proposed, commit `e9875b70a`, not built) adds
  `audit_events.hash_version`: NULL = legacy trial, 3 = v3 only, any other value BROKEN, and
  a NULL row after the first v3 row is BROKEN.
- `repair-row` requires the master passphrase, the recovery key on stdin and two different
  names. The recovery key is checked against the install's stored recovery-key record
  (`checkRepairRecoveryKey`, `server/admin/audit_repair_row.go`); it is a gate of the shipped
  binary, not a key the record is signed with.
- The incremental online verifier already uses the word "segment" for a slice of a walk
  (`auditVerifyMinSegmentWidth`, `internal/core/audit_verify_incremental.go`). This ADR says
  **chain segment** for the new concept; code names use `restart`.

## 3. What must hold

1. **Never VALID again.** Once a restart exists, no verifier reports the deployment `VALID`,
   `SEALED` or `REPAIRED`, on either backend, in the posture or the evidence pack, after any
   number of full verifications.
2. **The closed segment stays as it was and keeps reporting its break.** Every row of it
   stays in place. A change to any of its rows after the restart reads BROKEN.
3. **No restart without the key.** A database writer without the checkpoint key cannot make
   a marker that authenticates, so cannot clear an alarm.
4. **No online path.** No API, gRPC, web or CLI-over-HTTP route; a stolen admin session or
   token cannot restart a chain.
5. **The person is recorded**: in the signed record, in the chain, in every verify report.
6. **Narrowest tool first.** Where `accept-loss` or `repair-row` would take the break, the
   restart refuses and names that command.
7. **One chain format version mechanism** shared with hash v3 (section 9).

## 4. Operator flow

### 4.1 Who may run it

Offline only, the same posture as `repair-row`: every server stopped, the exclusive database
lock (`--force` refused), the master passphrase (from which the checkpoint key is derived),
the recovery key on stdin, and two different names, `--operator` and `--approver`. No route
of the running server reaches it.

> **Decision for Andrei (D1): authority.**
> (a) Offline, passphrase plus recovery key plus two names, as `repair-row`.
> (b) Online, an admin with step-up through the API.
> **Recommendation: (a).** A restart ends a standing alarm; a stolen admin session must not
> be able to do that (requirement 4). There is no break-glass session offline, and the
> break-glass activation of the server is an access grant, not a key-holder action. Custody
> under (a) is two secrets, not two logins: one person holding both can act alone. The record
> and the runbook say so.

### 4.2 The command

```text
keyorix-server admin audit restart-chain \
  --expect-first-broken-id <id> \
  --operator "<name>" --approver "<name>" \
  --reason "<incident or ticket, no secrets>" \
  --evidence-sha256 <digest of the evidence copy and the verify-audit --json report> \
  --recovery-key - [--passphrase-file <f> | --passphrase-fd <n>] \
  [--anchor <export-checkpoint file> | --anchor-sha256 <hex>] [--anchor-dir <dir> ...] \
  [--confirm] [--resume-seal <digest>] --config <keyorix.yaml>
```

- `--expect-first-broken-id` is the id the operator read in the break report. A different
  first broken id refuses ("the chain breaks at #N, not #M: read the current report"). It
  stops a restart planned on an old report.
- `--anchor`, `--anchor-sha256`, `--anchor-dir` and the configured
  `audit.anchor_publication.dir` are read exactly as `accept-loss` reads them (ADR-129 §5.2):
  each authenticated anchor is a pin; an unreadable directory refuses; an anchor under a seal
  list the database does not hold refuses as a rollback.

### 4.3 What it checks before writing

1. A fresh full walk under the checkpoint key. The current segment is `BROKEN`. It refuses on
   `VALID`, `SEALED` or `REPAIRED` ("nothing to restart"), on `INDETERMINATE` (an untrusted
   verification state: "run a full verification first"), on the pre-#1452 encoding (run
   `migrate-chain-encoding`), on a key mismatch (key-rotation runbook), on an unfinished seal,
   repair or restart (complete it first), and on an altered earlier record.
2. Requirement 6: it runs the `accept-loss` and `repair-row` planners over the same walk. If
   one of them would take **every** break, it refuses and names the command. A break mixing
   kinds (a gap plus a modified row with no original) is taken by the restart.

> **Decision for Andrei (D2): scope.**
> (a) Any standing break of the current segment that neither `accept-loss` nor `repair-row`
> takes: a modified row without original or pin, a modified control event, a rewrite of many
> rows, a verification-state discontinuity on an intact chain.
> (b) Modified rows only, as #4824 is worded.
> **Recommendation: (a).** Each case in (a) leaves the same permanent alarm today, and the
> marker records each break the same way. (b) would leave the other cases with the problem
> #4824 describes.

3. The plan is printed and nothing is written without `--confirm`:

```text
Restart plan for the audit chain (writes nothing without --confirm)
  current segment 1: audit events #1 through #1041 (1041 rows)
  first broken row:  #18  the row was changed after it was written (entry_hash does not recompute)
  last pinned row:   #12  certified by checkpoint #3 (2026-12-01T09:00:00Z)
  first suspect row: #13  (#13 through #17 recompute, but nothing signed pins them)
  further breaks:    none
  closed tail:       #1041 7c1e...
  accept-loss: refused (a modified row, not a lost one)
  repair-row:  refused (no original copy given; nothing to compare with)
After the restart:
  segment 1 is closed: it stays BROKEN at #18 in every report, and any later change to its rows reads BROKEN
  segment 2 starts with event system.audit_chain_restarted; checkpoints resume for it
  'admin verify-audit' reads RESTARTED (exit 7) from now on, never VALID
  recorded: operator "<name>", approver "<name>", host user "<os user>", reason, evidence digest
Nothing was written: re-run with --confirm to restart the chain.
```

### 4.4 What it writes, in order (a crash reads BROKEN, a resume finishes)

1. The restart record (section 5.1), appended to `audit_seals`.
2. The genesis row of the new segment (section 5.2), event `system.audit_chain_restarted`.
3. A fresh checkpoint over the genesis row, bound to the new seal list; the high-water mark;
   the SQLite host witness; the anchor publication when `audit.anchor_publication.dir` is set.
4. The verification state, with the closed segment's breaks in its accepted list (kind
   `restart`).

A run that stops part way reads BROKEN ("restart record #k has no genesis row" or "a
checkpoint is older than restart record #k"). `--resume-seal <digest>` completes it, with the
same rule as `accept-loss`: nothing is written without the digest the plan prints, and a
resume of a record you did not just write is treated as a rollback until proven otherwise.

### 4.5 What it prints after `--confirm`

```text
Restarted: restart record #2 (record 4be0...). Segment 1 is closed at #1041, BROKEN at #18 as recorded.
Segment 2 starts at #1042 (system.audit_chain_restarted). New checkpoint #57 certifies through #1042.
Published the new checkpoint to /var/lib/keyorix/anchors/anchor-restart-2-1042.json (audit.anchor_publication.dir).
Next: start every server on a binary that knows hash version 4 (an older one reads the chain BROKEN).
'keyorix-server admin verify-audit' now exits 7 (RESTARTED). Export a fresh anchor with
'keyorix-server admin audit export-checkpoint' into every other anchor directory and keep it with the evidence.
```

## 5. The marker

The marker is two objects that name each other: a MAC'd record in the seal list, and a
self-describing genesis row in the chain. Neither is valid without the other.

### 5.1 The restart record (seal record `v: 3`, kind `restart`)

Stored and MAC'd exactly as every seal record (`aseal-v1` line, HMAC-SHA256 under the
KEK-derived checkpoint key, domain `auditseal-v1\x00` + kid), chained by `seq` and `prev`.
`v: 3` makes every existing reader refuse it (BROKEN, never VALID).

| Field | Meaning |
|---|---|
| `v`, `seq`, `prev`, `at`, `kind` = `restart` | as every seal record |
| `deployment_id` | the trail's deployment binding; a record replayed into another deployment does not match |
| `operator`, `approver`, `os_user`, `host` | who ran it; `operator` and `approver` must differ (case-insensitive) |
| `reason`, `evidence` | as `accept-loss` (no secrets; SHA-256 of the evidence kept) |
| `segment` | number of the new segment (2 for the first restart) |
| `closed.from` | first row of the closed segment: id and the hash it starts from (genesis constant, retention anchor or previous genesis) |
| `closed.last_pinned` | newest row of the closed segment whose hash a signed artifact certifies and the walk confirms: id, hash, artifact (checkpoint id, high-water, verification state, retention anchor, witness, anchor file digest, earlier seal). Absent when nothing signed pins any row |
| `closed.first_suspect_id` | `last_pinned.id + 1`: the first row a rewrite with recomputed hashes could have changed unseen |
| `closed.last_good` | last row before the first break whose walk recomputes: id, hash |
| `closed.breaks[]` | every break of the closed segment in id order: id, kind (`modified`, `linkage`, `missing`, `null_column`, `control_event`, `state_discontinuity`, `unknown_version`), the stored `entry_hash`, `row_digest` = SHA-256 of the row's canonical bytes as read at restart. At most 1,000 entries |
| `closed.break_spans[]` | when there are more than 1,000 breaks: the rest as id spans without per-row digests (a further change inside a span is caught only through the tail hash, item below) |
| `closed.break_count` | total breaks |
| `closed.tail` | last row of the closed segment: id, stored `entry_hash`, row count of the segment |
| `before` | newest authenticated certification before the restart (events, head id, head hash, source), as `accept-loss` |
| `anchor` | the `--anchor` file or digest, when given |

What the record commits to: the clean part of the closed segment through its hash chain
(`last_good` and `last_pinned`); each broken row's exact bytes as found (`row_digest`); the
rest of the closed segment through its stored tail hash. So the closed segment is frozen as it
was at restart time: a later edit either recomputes hashes up to the tail (tail hash differs),
or does not (a new break not in the list, or a listed row whose digest differs).

### 5.2 The genesis row (hash version 4)

One row, `event_type = system.audit_chain_restarted`, written under the chain lock. Its
description names the record (`seq`, digest, segment) and the closed tail id.

- `prev_hash` = hex SHA-256 of `"keyorix-audit-segment\x00" || deployment_id || "\x00" ||
  segment || "\x00" || record digest`. The new segment hangs off the record, not off the
  closed tail.
- `hash_version = 4`. Entry hash v4 = the domain tag `keyorix-audit-v4`, encoded exactly as
  v3 encodes its tag, then the v3 input (the v2 TLV fields starting with `prev_hash`, then
  `machine_identity_id` as presence byte plus uint64), then `segment` and the record digest
  as two more TLV fields.
- Every later row is hash version 3. A NULL row after the genesis is BROKEN (section 9).

Why a row version and not the record alone: the row says what it is to every chain walker
(online incremental verifier, `auditverify`, exports), so no walker has to guess a boundary
from a missing link; and a walker that does not know version 4 reads it BROKEN by the v3 rule
"any other value is BROKEN".

### 5.3 Signature

> **Decision for Andrei (D6): how the marker is authenticated.**
> (a) The HMAC of every seal record, under the KEK-derived checkpoint key.
> (b) That HMAC plus an asymmetric signature (the evidence-signing key) so an auditor without
> the KEK can check the record.
> **Recommendation: (a).** Every other audit artifact (checkpoint, high-water mark, seal,
> repair, verification state, published anchor) is authenticated the same way; an auditor
> without the KEK relies on published anchors for all of them. Asymmetric verification is a
> question for the whole anchor format, not for this record alone.

## 6. What the verifiers report

### 6.1 Walk rules

- Segments are read from the authenticated restart records. Segment 1 runs from the first row
  (or the retention anchor) to the first record's `closed.tail`; segment k+1 runs from its
  genesis row to the next record's tail, or to the head.
- A **closed segment** is checked against its record: rows from `closed.from` to `last_good`
  recompute and end at `last_good.hash`; the breaks found are exactly `breaks[]` plus
  `break_spans[]`, each listed row's canonical bytes hash to its `row_digest`; the walk
  between breaks recomputes; the stored tail hash equals `closed.tail`; the row count equals
  the recorded count less rows a signed retention anchor proves purged. Checkpoints, anchors
  and witnesses signed under the seal list as it was before the restart pin rows of the
  closed segment, as they do today.
- The **current segment** is walked from its genesis row exactly as a chain is walked today,
  with today's verdicts (accepted losses and repairs inside it included).
- The genesis row is the next id after `closed.tail`. Any row between them, a version 4 row
  that no record names, a record with no genesis row, a genesis whose `prev_hash` or hash does
  not match its record, two records naming one segment: BROKEN.

### 6.2 Verdict per case

| Closed segment(s) | Current segment | Top-level verdict | `verify-audit` exit | CLI `audit verify` exit | Online status |
|---|---|---|---|---|---|
| as recorded | VALID, SEALED or REPAIRED | **RESTARTED** | 7 | 7 | `restarted` |
| as recorded | INDETERMINATE | INDETERMINATE | 2 | 1 (NOT PROVEN) | `not_proven` |
| as recorded | BROKEN | BROKEN (names the segment) | 1 | 1 | `broken` |
| changed after the restart | any | BROKEN ("closed segment 1 changed after restart #k") | 1 | 1 | `broken` |
| record MAC fails, genesis missing or mismatched | any | BROKEN | 1 | 1 | `broken` |
| older verifier (this or any earlier main) | any | BROKEN (seal `v: 3` and hash version 4 refused) | 1 | 1 | `broken` |

Rank: `VALID < REPAIRED < SEALED < RESTARTED < INDETERMINATE < BROKEN`. A restarted chain with
accepted losses or repairs in its current segment reads RESTARTED and lists them. Exit 7 is
the same in both tools because 6 already means "unreachable" in the CLI.

> **Decision for Andrei (D3): verdict.**
> (a) A new verdict `RESTARTED`, exit 7 in both tools, online `restarted`, posture
> `chain_verified: false`.
> (b) Reuse `SEALED` (exit 4).
> **Recommendation: (a).** `SEALED` tells a reader "some events are missing, the rest is
> authentic"; after a restart a whole segment is known tampered and stays readable. Scripts
> that map exit 4 to "accepted loss" must not read a restart as one. A plain `BROKEN` would
> keep the alarm on, which is what the decision of 2026-12-10 ends.

### 6.3 What `verify-audit` prints for an install with a marker

```text
Verdict: RESTARTED
The audit chain was restarted: restart record #2, 2026-12-20T10:15:02Z, operator "<name>", approver "<name>", host user "<os user>".
Current segment 2: audit events #1042 through #1310 (269 events). Every check passed; checkpoint #61 certifies through #1310.
Closed segment 1: audit events #1 through #1041. BROKEN at #18 (the row was changed after it was written), as recorded; unchanged since the restart.
  last pinned before the break: #12 (checkpoint #3)
  unpinned: audit events #13 through #17 (nothing signed pinned them before the break)
  further breaks recorded: none
Seal records (accepted audit losses, repaired rows and restarts): 1
  #1 restart, segment 2, reason "<reason>", evidence <digest>
```

`--json`: `verdict: "RESTARTED"`, `segments[]` with `number`, `from_id`, `through_id`,
`closed`, `verdict` (a closed one reads `BROKEN`), `first_broken_id`, `last_pinned_id`,
`unpinned`, `breaks[]`, and `seal.seals[].kind = "restart"`. The posture reads
`chain_verified: false`; the evidence pack lists each segment.

### 6.4 The closed segment's rows in other views

> **Decision for Andrei (D7): flag closed-segment rows in `audit logs`, the API, the web UI,
> exports and SIEM delivery?**
> (a) No per-row flag in the first version: the verdict, the record and every verify report
> name the suspect range, as today's BROKEN report does.
> (b) A per-row integrity field on every audit read surface, every caller in one change.
> **Recommendation: (a).** It is no worse than today, where the same rows show unflagged
> under a BROKEN chain. (b) is the per-row flag the repair draft rejected for option (C): a
> reader that forgets the flag fails silently. If wanted, (b) is its own design.

## 7. Checkpoints, anchors and the rollback witness (ADR-127, ADR-129)

- **What stops being refused.** Checkpoints (the server's periodic one and `keyorix audit
  checkpoint`), `export-checkpoint`, anchor publication, high-water and witness updates, and
  every operation that refuses on BROKEN but proceeds on SEALED (the implementation session
  lists them from the code, with a test each). `accept-loss` and `repair-row` work again for
  breaks inside the current segment.
- **What is published.** Step 3 of section 4.4 publishes the new checkpoint like any other.
  The checkpoint form does not change: it is bound to the seal list (count and newest
  digest), which now includes the restart record. `chained_events` keeps its meaning (every
  chained row of every segment plus purged units), so ADR-127's comparison of a database with
  its newest anchor is unchanged.
- **Server start (ADR-127 §5.3).** The newest anchor after a restart is signed under the seal
  list with the record and must be found in the database, as today. Anchors from before the
  restart are signed under a shorter seal list the database still holds: listed, used as pins
  for the closed segment, never a refusal (the `accept-loss` rule for files from before an
  earlier seal).
- **Rollback past the restart.** A database put back to before the restart lacks the record:
  every anchor or witness signed after it is under a seal list the database does not hold, and
  the server at start, `accept-loss`, `admin restore` and `verify-audit --anchor-dir` refuse it
  as a rollback (ADR-129 §5.6). Without any anchor directory (PostgreSQL without
  `audit.anchor_publication.dir`) such a rollback is not detected as a rollback, but it reads
  the original break: BROKEN, never VALID. A rollback to before the break itself is option 2 of
  the runbook (`admin restore --allow-rollback`) and unchanged.
- **SQLite witness (ADR-129).** Written in step 3 under the new seal list, as `accept-loss`
  writes it.

## 8. Abuse analysis

**Key custody assumption.** The checkpoint key is derived from the KEK. Whoever can derive it
(the master passphrase, or a key provider that unwraps the KEK) can write any audit artifact:
checkpoints, seals, repairs, the verification state, and now restart records. Everything
below assumes the database writer does not have it. The recovery key and the two names are a
gate of the shipped command, not part of the MAC.

| Actor | Attempt | Result |
|---|---|---|
| Database writer, no key | Insert a restart record | MAC fails: BROKEN |
| | Insert a version 4 row, or set an existing row's version to 4 | no record names it: BROKEN |
| | Copy a record from another deployment or an older backup into the seal list | `deployment_id`, `seq`/`prev` or the MAC fail: BROKEN; a whole-database rollback is covered by section 7 |
| | Delete the record and the genesis row | the new segment's rows no longer link and every checkpoint after the restart is under a seal list the database lacks: BROKEN (an alarm, never VALID) |
| | Edit a closed-segment row after the restart, with or without recomputing hashes | a new break, a changed `row_digest` or a changed tail hash: BROKEN |
| | Cut the newest rows of the current segment | as today: checkpoints, high-water, witness, anchors |
| | Write a NULL-version row after the genesis | BROKEN (section 9) |
| Holder of a stolen admin session or API token | Restart through any route | no route exists (requirement 4) |
| Insider with passphrase and recovery key, running the shipped command | Restart to end an alarm | allowed and recorded: operator, approver, host user, host, reason, evidence digest in the MAC'd record; the genesis event in the chain (SIEM receives it); RESTARTED in every report for the life of the deployment; the published anchor's seal list counts one more record, so an off-host anchor directory shows that a restart happened and when |
| Holder of the checkpoint key with own code | Write a restart record without the recovery key or with invented names | possible: the names and the host user are what the writer typed. Same as today for seals and repairs |
| | Tamper, then restart to hide it | the tamper is in the closed segment's recorded breaks, the deployment reads RESTARTED for ever, and anchors published before the restart still certify the old heads |
| | Rewrite the whole chain and re-sign everything to read VALID | possible today without any restart (ADR-029); only anchors held off the host (ADR-127, write-once media) detect it. The restart adds no capability a key holder lacks |

## 9. One versioning mechanism with hash v3

- **Shared mechanism.** The row column `audit_events.hash_version` from the hash-v3
  amendment, read from the row, one registry in the store and in `auditverify` that maps a
  version to its encoder and its linkage rule, golden-tested byte for byte between the two:
  NULL legacy trial; 3 the v3 encoding, prev = previous row's entry hash; 4 the v4 encoding,
  prev = the segment genesis of the record that names it; anything else BROKEN.
- **The second change extends one rule.** The v3 amendment says a NULL row after the first
  version 3 row is BROKEN. With version 4 this reads: a NULL row after the first row with any
  non-NULL version is BROKEN. The ADR-029 amendment text is not edited here; the
  implementation of this ADR changes the code rule and its test, and ADR-029 gets the sentence
  when the v3 amendment is accepted (see the report of this session).
- **Order.** Hash v3 lands first. Both need the audit append path (PERF-AUDIT-LOCK-1 #5448
  and OPT-AUDIT-RT-1), and v3 introduces the column and registry this design only adds a
  value to. The restart implementation then adds version 4, the seal kind and the verdict.

> **Decision for Andrei (D4): landing order.**
> (a) Hash v3 first, the restart second.
> (b) The restart first: it adds the column and the registry itself, writes version 4 rows
> only (v3 encoding with `machine_identity_id` absent), and hash v3 then adds version 3.
> **Recommendation: (a).** (b) defines the v4 encoding over a v3 input that does not exist
> yet and makes the v3 session rewrite the registry it would have created. Both are blocked
> by the same owner of the append path, so (b) gains no time.

**Pre-1.0 breaking changes used here** (no customers yet): an older binary reads a restarted
chain BROKEN and there is no downgrade after a restart (no compatibility reader for seal
`v: 3` or hash version 4 in older verifiers); after a genesis row every row must carry a
version (no NULL legacy rows in a new segment). Nothing else breaks: chains without a restart
verify as they do under hash v3.

## 10. Migration and compatibility

- **Schema.** None beyond hash v3's column. The record lives in the existing `audit_seals`
  metadata row; the genesis is an `audit_events` row. PostgreSQL and SQLite are the same.
- **Writing the genesis.** A store method appends one row with an explicit `prev_hash` under
  the chain lock (PostgreSQL advisory lock, SQLite exclusive lock). It must not go through the
  ADR-131 (4b) single-statement path, which reads the head and links to it. After the genesis,
  the flusher links to the genesis row as to any head. A restart is one sequential segment
  after another; it is not ADR-131 option (3) (several concurrent chains), which stays
  rejected.
- **Replicas.** Every server is stopped for the restart. Before any starts again, every
  replica runs a binary that knows version 4: a binary that knows only v3 reads the chain
  BROKEN (fail closed) and refuses checkpoints on that replica.
- **Retention (ADR-132).** A purge of the closed segment follows the normal rules (legal hold,
  contiguous id prefix, signed retention anchor). A break with an id the retention anchor
  proves purged is no longer checked; the record stays in `audit_seals` (retention never
  touches it), so the report still says that segment 1 was closed at #N and broke at #M, now
  "purged by retention through #P". Partition `DETACH`/`DROP` (step 2) is the same purge.

> **Decision for Andrei (D5): retention of a closed segment.**
> (a) Normal retention, as above.
> (b) An implicit hold on the closed segment until an operator releases it.
> **Recommendation: (a).** ADR-132 keeps legal-hold semantics unchanged; an operator who
> needs the closed segment kept places a legal hold, and the evidence copy of runbook
> section 6 is taken before any restart. (b) would add a second hold mechanism.

- **Backup and restore.** `admin backup` copies the seal row and every row. `admin restore`
  runs `verify-audit`: it must accept RESTARTED as it accepts SEALED (a code change, with a
  test), printing the verdict. Restoring an archive from before the restart onto a deployment
  whose anchors are from after it is refused without `--allow-rollback` (ADR-129 §5.4), and
  then reads the original break.
- **Key changes.** `rotate-kek` and `migrate-provider` carry the record over as they carry
  seals and repairs (re-MAC under the new key inside the signed key transition).
- **ADR-112 Amendment 9.** A restart ends a standing alarm, so it is in the fail-closed
  class: its audit row (the genesis) is part of the command; if it cannot be written the
  command fails and the chain reads BROKEN until resumed.

## 11. Red-first tests and the sessions to build it

Every test runs on SQLite and PostgreSQL (`kpg`; `closures-pg` in CI) unless it is pure
encoding. Each one fails on main before its code exists (compile-only red for a new symbol is
said so in the PR).

| Test | Package | Shows |
|---|---|---|
| `TestHashV4_GoldenBytes_StoreEqualsAuditverify` | `internal/auditverify` | the v4 encoder and the genesis derivation match byte for byte |
| `TestHashVersion_NullAfterAnyVersion_Broken` | `internal/auditverify` | the widened monotonic rule |
| `TestParseSeals_RestartV3_OlderParserRefuses` | `internal/auditverify` | an older reader reads BROKEN |
| `TestRestartChain_ModifiedRowNoOriginal_Restarted` (UPDATE row 18, restart, full verification twice, server restart) | `internal/core`, `server/admin` | RESTARTED, exit 7, never VALID; checkpoints resume |
| `TestRestartChain_RefusedWhenAcceptLossOrRepairTakesIt` | `internal/core` | requirement 6 |
| `TestRestartChain_RefusesValidSealedRepairedIndeterminate` | `internal/core` | nothing to restart |
| `TestRestartChain_ExpectFirstBrokenIDMismatch_Refused` | `server/admin` | stale-report guard |
| `TestRestartChain_RequiresRecoveryKeyAndTwoNames` | `server/admin` | section 4.1 |
| `TestRestartChain_NoOnlineRoute` | `server/admin` | requirement 4 |
| `TestRestartChain_ForgedRecordNoKey_Broken`, `..._Version4RowWithoutRecord_Broken`, `..._RecordFromOtherDeployment_Broken`, `..._RecordAndGenesisDeleted_Broken` | `internal/auditverify`, `internal/core` | section 8, rows without the key |
| `TestRestartChain_ClosedSegmentEditedAfterRestart_Broken` (edit with and without recomputed hashes, a listed row and an unlisted row) | `internal/auditverify` | requirement 2 |
| `TestRestartChain_RowBetweenTailAndGenesis_Broken` | `internal/auditverify` | walk rule |
| `TestRestartChain_BreakInNewSegment_Broken`, `..._AcceptLossInNewSegment_Restarted` | `internal/auditverify` | per-segment verdicts |
| `TestRestartChain_CrashAtEachStep_ReadsBrokenThenResumes` | `internal/core` | section 4.4 order |
| `TestRestartChain_RollbackPastRestart_AnchorDirRefuses` | `server/admin` | section 7 |
| `TestRestartChain_RetentionPurgesClosedSegment_StillRestarted` | `internal/core` | D5 (a) |
| `TestRestartChain_CarriedOverRotateKEK` | `internal/encryptionops` | key changes |
| `TestRestore_AcceptsRestartedArchive` | `server/admin` | backup and restore |
| `TestDifferential_RestartSeal` (core against `auditverify` over seeded databases) | `internal/auditverify` | the two implementations agree |
| `TestAuditVerify_RestartedExit7` | `cli/cmd` | CLI exit and text |
| a new restart drill next to `scripts/drills/repair-row.sh` | both backends | the operator path with the real binaries |

New invariants with the implementation: a restarted chain is never valid; a closed segment
is frozen at restart time; a version 4 row exists only with its record; the genesis is never
written through the server's append path.

Sessions, in order, each one PR based on main:

1. **AUDIT-HASH-MACHINE-ID-1 re-run** (Opus): hash v3, after #5448 and OPT-AUDIT-RT-1.
2. **AUDIT-RESTART-FORMAT-1** (Opus): the registry gains version 4, the genesis derivation, seal
   `v: 3` kind `restart` in `internal/core` and `internal/auditverify`, golden and
   differential tests, the walk rules and the RESTARTED verdict in `auditverify`. No command.
3. **AUDIT-RESTART-CMD-1** (Opus): the planner and writer in `internal/core`, the store's
   genesis append, `admin audit restart-chain`, the verification state, the online status,
   restore acceptance, key-change carry-over, the drill. Coordinate the store part with the
   audit write path owner; the CLI exit code needs the `cli/` owner (CLI-UX-2) or its own small
   PR.
4. **AUDIT-RESTART-DOCS-1** (Sonnet, Opus review): runbook, known limitations, pilot gaps,
   the metric label (`kind="restart"`, the observability owner), an `upgrading.d` note.
   Container and Kubernetes checks: pending e2e VM.

## 12. Docs that change when it is built

- [Runbook](operator/audit-chain-break-runbook.md): a section 3d for RESTARTED next to 3b and
  3c; section 7 gains option 5 (the restart) with the command, the plan and the custody note;
  section 8's bullet "A modified row with no surviving copy ... stays BROKEN" becomes the
  restart; the "verification state discontinuity ... cannot be accepted" bullet likewise if
  D2 is (a).
- [Known limitations](operator/known-limitations.md), "No restart after a break caused by a
  modified row": the remaining "still stays BROKEN" sentence is replaced by the restart and
  its proof; a new line: a restarted deployment is never valid again and cannot run an older
  binary.
- [Pilot runbook gaps](operator/pilot-runbook-gaps.md) row 5c: the no-original case becomes
  "works" with the drill and the tests.
- An `upgrading.d` note: exit 7, the new verdict and status, upgrade every replica before the
  first start after a restart.

Until then these documents point at this ADR as the proposed design.

## 13. Decisions for Andrei (summary)

| # | Question | Options | Recommendation |
|---|---|---|---|
| D1 | Who may restart | (a) offline, passphrase + recovery key + two names; (b) online admin with step-up | (a) |
| D2 | Which breaks | (a) every break the other two commands refuse; (b) modified rows only | (a) |
| D3 | Verdict | (a) new RESTARTED, exit 7; (b) reuse SEALED | (a) |
| D4 | Landing order | (a) hash v3 first; (b) restart first | (a) |
| D5 | Retention of a closed segment | (a) normal retention and legal hold; (b) implicit hold | (a) |
| D6 | Marker authentication | (a) seal HMAC; (b) plus an asymmetric signature | (a) |
| D7 | Per-row flag in read views | (a) none in the first version; (b) a field on every read surface | (a) |
