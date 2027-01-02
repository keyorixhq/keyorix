# Audit-chain break runbook: what the verifier says, tampering or truncation, what to keep

The audit trail is a hash chain (ADR-029): every `audit_events` row carries the hash of the
row before it, and signed checkpoints certify how long the chain was. This runbook covers
the moment a verifier stops saying VALID: what each report means, how to tell a benign
cause from tampering, what you can and cannot do about it, and which evidence to keep.
Background: [ADR-029](../adr-029-audit-log-tamper-evidence.md),
[offline verification](../compliance/OFFLINE-AUDIT-VERIFICATION.md), the
[threat model](../security/threat-models/audit-chain.md), and
[AIRGAP_RUNBOOK.md](../AIRGAP_RUNBOOK.md) for exporting anchors.

Output captured on `deb388fb3`, 2026-11-22, native (SQLite copies; sections 3a and 3b). It includes #4553 (the `--db` private copy). Tokens, keys and paths are replaced by placeholders.

**No command silently repairs a broken chain or restarts it, on purpose.** Silently
"fixing" a chain that may reflect tampering would destroy the evidence
(`server/admin/recover_admin_logic.go` says so). Two offline commands change how a break reads,
each only on proof and each leaving the break on record. `keyorix-server admin audit
accept-loss` handles rows that are **gone** (a gap or a proven tail truncation): it records the
loss in a signed seal, and the chain then reads **sealed**, never valid again. `keyorix-server
admin audit repair-row` handles a row that was **modified** after it was written and whose
original hash a signed artifact certifies: it puts the original bytes back from a copy that
recomputes to that hash, keeps the modified bytes in a signed repair record, and the chain then
reads **repaired**, never valid again (section 3c, section 7 option 4). `accept-loss` refuses a
modified row (`that is a modified row, not a lost one (see admin audit repair-row)`), writes
nothing, and `verify-audit` keeps reading BROKEN with the same first broken id
(`TestAcceptLoss_ModifiedRow_RefusedAndStaysBroken`, `server/admin`). Everything else below is
triage, containment and evidence. Section 7 lists what does exist, section 8 what is missing.

## 1. Which verifier said it

| Where | Command / signal | Verdicts |
|---|---|---|
| Running server | `keyorix audit verify` (add `--full` for a full walk now, `--json` for the raw result) | `VALID`, `BROKEN`, `NOT PROVEN`, `SEALED` (prints the seal's `state_reason`), `REPAIRED` (section 3c); non-zero exit unless `VALID`, and `SEALED` exits 4 and `REPAIRED` 5 like `keyorix-server admin verify-audit` |
| Prometheus (these series are on the authenticated `GET /api/v1/admin/scheduler-metrics`, **not** on `/metrics`: a scrape of `/metrics` on a server with a recorded break has none of them, RUNBOOK-CAPTURE-2) | `keyorix_audit_verify_failure_recorded` (1 while a break is recorded: page on it), `keyorix_audit_verify_state_discontinuity` (1 while a sticky state discontinuity is recorded), `keyorix_audit_verify_state_rejected`, `keyorix_audit_verify_last_success_timestamp_seconds{check="tail"\|"full"}` | |
| Compliance posture | `GET /api/v1/compliance/posture`, field `audit_integrity` | reads the persisted state, walks nothing |
| Offline, independent code | `keyorix-server admin verify-audit` | exit `0` VALID, `1` BROKEN, `2` INDETERMINATE, `3` usage/input error |
| Restore | `keyorix-server admin restore` runs `verify-audit` on the archive's chain, loaded but not yet installed | refuses (non-zero, nothing installed) on BROKEN |

How the server treats a break (`docs/specs/audit-incremental-verification.md` §3-§5):

- The first detection appends a `system.audit_chain_verification_failed` event to the chain.
- The failure is **sticky**. It clears only after a passing *full* verification that started
  after it. A real break never passes, so the alarm stays on: that is intended.
- While it is recorded, `POST /api/v1/audit/checkpoint` (and so `keyorix audit checkpoint`)
  refuses with 409: a broken chain is not re-notarised.
- `NOT PROVEN` is not a break. It means the server has no recent full verification, or its
  persisted verification state was untrusted (`system.audit_verification_state_rejected`
  event). Run `keyorix audit verify --full`, which clears it if the chain is sound.
- A reason starting `audit verification state discontinuity (<kind>)` is `BROKEN` and never
  clears: the signed verification state was deleted, garbled, signed under another key epoch,
  claims rows that are gone ("past the chain head"), or is an older row put back over a
  recorded break. That state held the proof of what was certified, so the server cannot say
  whether rows were lost before this point. It appends a
  `system.audit_verification_state_discontinuity` event, raises
  `keyorix_audit_verify_state_discontinuity` and `keyorix_audit_verify_failure_recorded`, and
  keeps checkpointing new rows. `--full` does not clear it. Treat it like a truncation
  (sections 2, 5, 6): compare against an external anchor, a backup or the high-water witness
  file. `rotate-kek` and `migrate-provider` carry the state over to the new key
  (`docs/design-audit-key-transition.md`), so an honest key change does not produce one.
  `key transition` means the transition record is missing, forged or for another epoch, and
  `other key epoch` means a key change that did not carry the state over (an older binary).
  A replica running a version from before this check that saves the state during a rolling
  upgrade, or after a binary rollback (upgrade-rollback.md §4A) and re-upgrade, drops the
  fields that place the row against the chain. That row is restarted (`not_proven`, a
  `system.audit_verification_state_rejected` event, "re-signed by an older server version")
  and the next passing full verification re-places it (#3708). It is still a `before a
  recorded break` discontinuity when a break, a discontinuity or a newer checkpoint was
  recorded after the older replica's save, when the older replica's own load rejected the
  row (deleted, put back or garbled: its save would launder that), when the row it re-signed
  still carried a rejection no full verification had cleared (fail closed), or when the newest
  `system.audit_verification_state_initialized` event names no state generation (written by
  a server from before #3708; the next save appends one that does). While an accepted loss
  or a key transition exists, an older replica's save is a `seal` / `key transition`
  discontinuity (it drops those fields), so stop older replicas before upgrading such a
  deployment. `admin audit
  accept-loss` accepts a discontinuity only together with a proven loss of rows; over an
  intact chain it stays sticky.
- New audit events keep chaining onto the current tail, so the service keeps working and
  the break stays where it is.

## 2. First steps: freeze before you touch anything

1. **Do not** run `recover-admin`, `migrate-chain-encoding`, `rotate`/`rotate-kek`,
   `restore`, or any SQL against `audit_events`, `audit_checkpoints` or `system_metadata`
   yet. Each either changes the evidence or (for `migrate-chain-encoding`) refuses on a
   chain that is broken for any reason other than the old encoding.
2. Take a copy of the database in a state you can hand to someone else.
   SQLite: stop the server, then copy `keyorix.db` **together with** `-wal` and `-shm`
   (committed rows can still be in the `-wal`; the main file alone can look truncated).
   PostgreSQL: a `pg_dump` of the database, plus the server's data-directory/PITR facts
   (section 6).
3. Record the verdict as a file, from the copy, so the live system is not in the picture:

   ```bash
   keyorix-server admin verify-audit --json --db /evidence/keyorix.db > /evidence/verify-no-key.json
   # PostgreSQL: --pg-dsn "host=... user=keyorix_audit_verify dbname=keyorix sslmode=require"
   echo $?    # 0 VALID, 1 BROKEN, 2 INDETERMINATE, 3 input error
   ```

   `--pg-dsn` gets its password from outside the DSN: `PGPASSWORD`, or a `.pgpass` / `PGPASSFILE`
   entry. `KEYORIX_DB_PASSWORD_FILE` is **not** read there, and without a password the command
   exits 3 with `failed SASL auth: ... password authentication failed`. The role needs `SELECT`
   on `audit_events`, `audit_checkpoints`, `system_metadata` **and** `break_glass_activations`
   (the recipe in [OFFLINE-AUDIT-VERIFICATION.md](../compliance/OFFLINE-AUDIT-VERIFICATION.md)
   lists the first three): without the last, the verdict is the same but "Owed break-glass audit
   records" says `NOT CHECKED ... permission denied for table break_glass_activations`.

   `--db` / `--pg-dsn` take no lock and never write. Without `--db`/`--pg-dsn` the command
   verifies the configured live database under the exclusive admin lock, so the server must
   be stopped (`--force` overrides the refusal; do not use it for evidence).

   A keyorix SQLite database is in WAL mode, and SQLite cannot read a WAL-mode file without
   creating `-wal`/`-shm` files beside it. So `--db` verifies a private copy instead: the
   database and its `-wal` (if present) are copied into a new `0700` directory under
   `$TMPDIR`, verified there, and the copy is deleted when the command ends, also on error
   and on Ctrl-C or SIGTERM (exit 130 or 143, no verdict). The copy is the whole vault
   database (secret ciphertext, password and token hashes, user data, the audit trail), so
   point `TMPDIR` at the evidence volume, or another volume with the same protection, not
   at a shared or unencrypted `/tmp`. A SIGKILL, an out-of-memory kill or a crash cannot
   run that cleanup: after one, delete any `keyorix-audit-verify-*` directory left under
   `$TMPDIR`. Only `--db` copies: `verify-audit` without `--db` (the configured database,
   under the admin lock) and the automatic verify after `admin restore` read the
   server's own database in place and need no `$TMPDIR`. A `-wal` beside the `--db` file
   that is not a regular file (a directory, a FIFO, a symlink) is refused (exit 3) rather
   than left out of the copy.
   The evidence directory can be read-only (an evidence share, `chmod 0500`), and its
   listing and bytes stay unchanged. An un-checkpointed `-wal` shipped with the copy is
   read, never skipped. The copy needs free space under `$TMPDIR` equal to the database
   plus its `-wal`; if that is not available the command exits 3 and names the shortfall,
   so set `TMPDIR` to a directory with room. A database whose `-wal` and `-shm` are both
   present in a writable directory may be in use by a SQLite process, so it is read in place
   (a copy taken under a live writer could be torn): no entry is added and the database and
   `-wal` bytes stay as they were, but SQLite may rewrite the `-shm`, its shared-memory index.
   To keep the `-shm` of an evidence copy untouched as well, make its directory read-only
   (`chmod 0500`); it is then verified from a private copy.
4. Re-run it with the checkpoint key, which is what makes truncation visible. Derive the key
   with the server stopped and keep the file off the audited host (it is a shared secret:
   with the database it can forge a history):

   ```bash
   keyorix-server admin audit export-checkpoint-key --output /secure/checkpoint.key --config ./keyorix.yaml
   keyorix-server admin verify-audit --json --db /evidence/keyorix.db \
     --checkpoint-key-file /secure/checkpoint.key > /evidence/verify-with-key.json
   ```

   The master passphrase comes from `KEYORIX_MASTER_PASSWORD` / `--passphrase-file` /
   `--passphrase-fd` / `--passphrase-stdin`. The command needs `storage.encryption` enabled.
   Export the checkpoint key again after every `rotate-kek` (and `migrate-provider`): a key
   exported before the change reads BROKEN against the instance's newer state (section 4c).
   The same applies on an install with accepted-loss seals: `rotate-kek` re-signs the seal
   record, and a key exported before it fails the seal check with the stale-key reason.
5. If you hold an external anchor (an `export-checkpoint` file, ideally from write-once media),
   add `--anchor /path/checkpoint-<date>.json`; with `--tsa-roots <pem>` an RFC 3161 token is
   re-verified with no shared secret at all. The report's `Anchor source:` line says whether
   the anchor came from the flag or `audit.offline_anchor_path`. A configured
   `audit.offline_anchor_path` that cannot be read, or a config file that exists but fails to
   load, is a hard exit 3, never a silent "no anchor".

Read the whole report, including **What this run does NOT prove**. Without the key a bare
re-walk cannot see tail-truncation at all.

## 3. Reading the reason

`reason` / `first broken id` come from the first check that failed (BROKEN beats
INDETERMINATE beats VALID). Strings are from `internal/auditverify/verify.go`.

| Report says | Kind | Likely causes, in the order to rule them out |
|---|---|---|
| `event #N was hashed with the old audit-hash format ... not evidence of tampering` (JSON `reason_code`: `legacy_hash_encoding`) | content | Benign: the chain predates the 2026-08-16 encoding change. Section 4a. |
| `event #N's recorded entry_hash does not match the row's contents — the row was changed after it was written` | content | The row changed after it was written: tampering, or storage corruption. |
| `event #N's prev_hash does not link to the preceding event (row inserted, deleted, or reordered)` | linkage | Tampering, a manual `DELETE`, or a database restored/merged from two sources. `#N` is the first row **after** the hole (deleting #16 reports #17), or the first of two swapped rows. |
| `event #N has no entry_hash (chain data removed after a chained region began)` | content | Hash columns blanked or rows replaced by unchained rows. |
| `event #N has no hash_version after an earlier row carried one: ...` | content | An older server (schema epoch below 15, for example a v0.97.0 replica left running during a rolling upgrade) wrote the row, or its `hash_version` was removed. Section 3d. |
| `event #N carries hash_version V, which is not a known version (known: none, 3)` | content | The column was edited, or a newer server's rows read by an older verifier: upgrade the verifier first. Section 3d. |
| `event #N carries hash_version V but no entry_hash: ...` | content | The column was set on an unchained row by hand; the server never writes that. Section 3d. |
| `audit trail truncated below signed checkpoint #N: it certified X chained events, only Y remain` | truncation | Rows removed from the tail, **or** the database is an older state (restore, stale copy, PITR). Section 4. |
| `audit trail truncated below the certified high-water mark: N events were previously certified, only M remain` (captured, section 3a; no `first broken id` line) | truncation | Same as above, against the separate signed high-water row. |
| `audit event #N certified by checkpoint #M is missing (tail-truncation or genesis re-seed)` | truncation | Same; "genesis re-seed" means a whole replacement chain. |
| `audit event #N hash differs from signed checkpoint #M (certified head was rewritten)` | content | Tampering of the certified head row. |
| `audit checkpoint #N does not verify under the supplied checkpoint key (tampered, or the wrong key was supplied)` | key | Check the key version first (section 4c); tampering only if the key is right. |
| `audit high-water mark fails its signature under the supplied checkpoint key: supplied checkpoint key is version X, the instance signed with Y: re-export the key after every rotate-kek, or pass the earlier one with --previous-checkpoint-key-file` | key | Still BROKEN, exit 1, but a stale key: a key transition record signed by the supplied key proves a later `rotate-kek`/`migrate-provider` replaced it (#4922). Export the key again and re-run; pass the old one with `--previous-checkpoint-key-file`. A break that remains with the current key is real. |
| `the audit seal record cannot be trusted: seal #N fails its signature under the supplied checkpoint key: supplied checkpoint key is version X, the instance signed with Y: re-export the key after every rotate-kek, or pass the earlier one with --previous-checkpoint-key-file` | key | Same as the row above, for an install with accepted-loss seals: `rotate-kek` re-signs the seal record, so a stale key fails it before the high-water mark is checked. Still BROKEN, exit 1. Re-run with the current key; a seal that still fails then (`... (forged or altered, or the wrong key)`) is real. |
| `audit high-water mark fails its signature ... — the high-water row was tampered with, or the wrong key was supplied` / `is missing or malformed although a signed checkpoint exists` | key / tamper | No key transition record names the supplied key as replaced (or the row claims that key's own version): the wrong key (never this instance's, or from an older binary's key change with no record, section 4c), or the row was deleted/forged. |
| `earliest surviving audit event #N does not match the authenticated retention re-anchor` | gap | Rows removed outside a sanctioned purge, a stale anchor, or an older binary reading a newer anchor (section 4d). |
| `INDETERMINATE: retention gap present before event #N, unauthenticated` | gap | Usually a sanctioned retention purge verified without the key. Re-run with `--checkpoint-key-file`. |
| `Owed break-glass audit records: N UNSETTLED` | owed | Not a chain defect: [break-glass-runbook.md](break-glass-runbook.md) §2. |

The online report adds `Checkpoint:` (authenticated or not, key version) and `Retention gap:`
(none / SANCTIONED / UNAUTHENTICATED) lines that help here.

### 3a. What a real break looks like (captured, not derived)

Everything in this section is the output of the native binaries (`keyorix-server admin
verify-audit`, `keyorix audit verify`), re-captured on 2026-11-22 against a fresh SQLite install
with 20 audit events (#1-#13 from setup and the first server start, `auth.login` #14, the admin's
MFA enrolment #15-#17, three `secret.created` #18-#20), built from main at `deb388fb3`
(which includes #4553). The signed checkpoint from the first start certifies 10 chained events.
Each tamper was done directly in the database, on a copy made with the server stopped (the
database with its `-wal` and `-shm`), and each offline run used `--db <copy>`. Only the repeated
closing blocks (`Retention gap`, `Anchor source`, `Owed break-glass`, `What this run does NOT
prove`, `Generated at`) are cut, marked `[...]`; the `Error: audit chain verification: BROKEN`
line is on stderr. The paths, the key and the job id are placeholders or differ on your install.

**Untouched chain, no key** (`--db`, exit 0):

```text
Offline audit-chain verification
=================================
Verdict: VALID
  range:            id 1..20
  chained events:   20
  unchained legacy: 0

Checkpoint:
  present but UNAUTHENTICATED -- no --checkpoint-key-file was supplied, or it did not verify
[...]
```

**(a) One row's payload edited** (`UPDATE audit_events SET description=... WHERE id=18`). Exit 1:

```text
Offline audit-chain verification
=================================
Verdict: BROKEN
  reason:           event #18's recorded entry_hash does not match the row's contents — the row was changed after it was written
  first broken id:  18
  range:            id 1..20
  chained events:   17
  unchained legacy: 0

Checkpoint:
  present but UNAUTHENTICATED -- no --checkpoint-key-file was supplied, or it did not verify
[...]
Error: audit chain verification: BROKEN
```

**(b) A middle row deleted** (`DELETE ... WHERE id=17`). Exit 1. The report names the row **after** the
hole, not the deleted one:

```text
Verdict: BROKEN
  reason:           event #18's prev_hash does not link to the preceding event (row inserted, deleted, or reordered)
  first broken id:  18
  range:            id 1..20
  chained events:   16
  unchained legacy: 0
```

**(c) Two rows swapped** (rows 18 and 19 exchanged ids). Exit 1, the same reason and id as (b),
with `chained events: 17`. The report cannot tell a delete from a swap; the row contents
(`SELECT id, event_type, description FROM audit_events WHERE id BETWEEN 16 AND 20`) can.

**With the checkpoint key** a break reads the same (run for (a) and (c)), because the walk stops at
the first linkage or content failure. `chained events` counts the rows that verified *before* the break,
not the rows in the table. For (a) with the key the `Checkpoint:` line still read `present but UNAUTHENTICATED -- no
--checkpoint-key-file was supplied, or it did not verify` even though a key was supplied: the checkpoint was never
reached, so do not read that line as "wrong key"; the "What this run does NOT prove" list then ends with `no signed
checkpoint was found to authenticate: ... pass an --anchor exported earlier to rule it out`. An untouched
chain with the key prints `Checkpoint: authenticated, key version "ack-...", certifies 10 chained events` and `Verdict: VALID`
(range `id 1..20`, exit 0).

**Tail truncation** (`DELETE ... WHERE id>=18`, leaving 17 rows; the signed checkpoint certified 10).
That is still more rows than the checkpoint certified, so it is invisible to every run, with or without the key
(exit 0; with the key `Checkpoint: authenticated, ... certifies 10 chained events`):

```text
Verdict: VALID
  range:            id 1..17
  chained events:   17
  unchained legacy: 0

Checkpoint:
  present but UNAUTHENTICATED -- no --checkpoint-key-file was supplied, or it did not verify
[...]
  - no checkpoint signing key was supplied: tail-truncation and genesis re-seed are not detected by a bare linkage re-walk alone (a shorter, self-consistent chain still verifies) — only the linkage of rows still present in the table was checked
```

Cut below the certified count (`DELETE ... WHERE id>=8`, leaving 7 rows) and run with
`--checkpoint-key-file`: exit 1, and there is **no `first broken id` line** (nothing is
broken, rows are missing); read the count in the reason:

```text
Verdict: BROKEN
  reason:           audit trail truncated below the certified high-water mark: 10 events were previously certified, only 7 remain
  range:            id 1..7
  chained events:   7
  unchained legacy: 0

Checkpoint:
  present but UNAUTHENTICATED -- no --checkpoint-key-file was supplied, or it did not verify
[...]
  - no signed checkpoint was found to authenticate: a tail truncation that also deleted every checkpoint row, the high-water mark and the verification state looks exactly like a deployment that never wrote a checkpoint; pass an --anchor exported earlier to rule it out
```

The `--json` form carries the same fields (`"verdict": "BROKEN"`, `"first_broken_id": 18`,
`"chained_events": 17`, `"reason"`, `"not_proven"`); for a truncation `first_broken_id` is absent.

**The running server** (`keyorix audit verify --full`, SQLite, break (a) on a copy served by its own
throwaway server; exit 1, so does `keyorix audit verify` without `--full` and with `--json`). The online
wording is shorter than the offline one and differs per kind:

```text
Full audit verification running on the server (job <job id>)...
Audit chain: BROKEN
  chained events:   17
  unchained events: 0
  head id:          0
  head hash:        
  checkpoint:       checked against a signed in-DB checkpoint (on-box truncation detection)
  first broken id:  18
  reason:           the recorded entry_hash does not match this row's contents, so the row was changed after it was written (event modified)
Error: audit chain verification FAILED (first broken id 18): the recorded entry_hash does not match this row's contents, so the row was changed after it was written (event modified)
```

The online reasons for (b) and (c) read `prev_hash does not link to the preceding event (row inserted,
deleted, or reordered)`. `head id: 0` and an empty `head hash` on a BROKEN report mean "no verified head",
not an empty chain. The first detection appended the event (`keyorix audit logs --event-type
system.audit_chain_verification_failed`):

```text
ID     TIME (UTC)           ACTOR            KIND      EVENT                                  DESCRIPTION
26     2026-11-22 01:32:33  system           system    system.audit_chain_verification_failed audit chain verification failed (job, state generation 4): the recorded entry_hash does not match this row's contents, so the row was changed after it was written (event modified)

Showing 1 of 1 total event(s).
```

and a checkpoint is refused while the break stands (`keyorix audit checkpoint`, exit 1). After the
detection above, which recorded the failure, the refusal reads (PostgreSQL walk, 2026-12-01):

```text
Error: write audit checkpoint failed: refusing to checkpoint: a verification failure was recorded at 2026-12-01T16:02:01Z (job: the recorded entry_hash does not match this row's contents, so the row was changed after it was written (event modified)) — investigate, then run a full verification (GET /api/v1/audit/verify?full=true) (HTTP 409)
```

Before any detection has recorded the failure, the 2026-11-22 SQLite capture of the same command
read `refusing to checkpoint a chain that does not verify: <reason> (HTTP 409)`.

### 3b. A gap that was accepted: SEALED (captured, #4230)

On another copy of the same install, an external anchor was exported first
(`keyorix-server admin audit export-checkpoint --output anchor.json`, 10 chained events through #10), then row #6
was deleted. With the checkpoint key (exit 1, `[...]` as above):

```text
Verdict: BROKEN
  reason:           event #7's prev_hash does not link to the preceding event (row inserted, deleted, or reordered)
  first broken id:  7
  range:            id 1..23
  chained events:   5
```

The `accept-loss` plan (nothing written, exit 1 with `Error: nothing was written: re-run with --confirm to accept this
loss`) and the run with `--confirm`, whose first lines are the plan's:

```text
$ keyorix-server admin audit accept-loss --first-broken-id 7 --operator "ops" --reason "INC-12" \
    --evidence-sha256 <digest from section 6> --anchor anchor.json --config ./keyorix.yaml
Verifying the audit chain under the checkpoint key (this walks every row)...
Seal #1 accepts 1 event(s) between audit event #5 and #7.
  gap: rows after #5 (hash 73b4d7774a87) up to #7 are gone; #7 resumes the chain (hash d55fb5e76902)
  certified before the loss: 10 events through #10 (signed checkpoint #1)
  surviving: 22 events through #23; a new checkpoint and high-water mark are signed for them
  unauthenticated: audit events #1 through #5 are pinned by no signed checkpoint, mark, anchor or state; a rewrite of them before this acceptance cannot be excluded (the seal records it)
  external anchor ff7df0e5775242a5ee84a858ff7fa757893758282bb7371fca0d92b28b8afbbe: authenticated, 10 events through #10
  clears walk: audit event #7's prev_hash does not link to #5 (rows between them removed)
After this the status is not_proven until a full verification completes, then sealed: never valid again.
Error: nothing was written: re-run with --confirm to accept this loss
```

With `--confirm` the same lines are followed by:

```text
Writing the seal record, the audit event, a fresh checkpoint and the verification state...
Accepted: seal #1 (record 18c91684cee5e9ca7dcb7a3ad52d96b4c4cf04c97b1f96d4f11242178e62ed5a). New checkpoint #2 certifies 23 events through #24.
Next: start the server. The status reads not_proven until a full verification completes, then sealed;
'keyorix-server admin verify-audit --checkpoint-key-file <key>' now exits 4 (SEALED). Export a fresh
anchor with 'keyorix-server admin audit export-checkpoint' and keep it with the evidence.
```

The two `not_proven` sentences above are the command's own text. Read them as "may read `not_proven`
briefly, then `sealed`". Walked 2026-12-02 on PostgreSQL and SQLite (an acceptance on a 35-event chain,
then a server start): the first `keyorix audit verify` after the start, before any `--full`, already read
`SEALED` (exit 4), and so did the next three calls. The acceptance writes the verification state, so a
start has a trusted one to answer from. `not_proven` is what a request reads while the server has none
(until its first verification cycle completes), so a script waiting on the seal should accept
`not_proven` for a short while and treat `sealed` (exit 4) as the settled reading. `valid` does not come back.

Afterwards, offline with the key and the anchor (exit 4, `Error: audit chain verification: SEALED` on stderr):

```text
Offline audit-chain verification
=================================
Verdict: SEALED
  reason:           the audit chain is sealed: 1 loss(es) of audit events were accepted with the checkpoint key (admin audit accept-loss); the rows that remain verify, the chain is not whole
  range:            id 1..24
  chained events:   23
  unchained legacy: 0

Checkpoint:
  authenticated, key version "ack-...", certifies 23 chained events

Accepted audit losses (seals): 1 recorded, authenticated: true
  seal #1 at 2026-11-22T01:32:00Z by ops: 1 event(s) lost; reason: INC-12; evidence sha256 ff661f5c0f8e1d77d9f4e9f4b0f1c6a5d3e2b1a09f8e7d6c5b4a39281706f5e4
    gap after #5, resuming at #7
    unpinned: audit events #1 through #5 were pinned by no signed checkpoint, mark, anchor or state when the loss was accepted; a rewrite of them before the acceptance cannot be excluded
    anchor sha256 ff7df0e5775242a5ee84a858ff7fa757893758282bb7371fca0d92b28b8afbbe (verified at acceptance): matches the supplied --anchor, which authenticates and covers the lost range

Retention gap:
  none -- the chain reaches genesis

Anchor source: flag

External anchor bundle (--anchor):
  sha256 ff7df0e5775242a5ee84a858ff7fa757893758282bb7371fca0d92b28b8afbbe
  authenticated and cross-checked against the live chain
[...]
  - anything about the 1 audit event(s) seal #1 accepted as lost (2026-11-22T01:32:00Z, by ops: INC-12): they are gone, and this run proves only the rows that remain
  - that audit events #1 through #5 were not rewritten before seal #1 was accepted: no signed artifact pinned them then (the seal records them as unpinned); compare them with a backup or an off-host anchor
```

Without `--checkpoint-key-file` the same database reads BROKEN (exit 1): `reason: event #7's prev_hash does not link to
the preceding event (...) (the audit seal record cannot be trusted: no --checkpoint-key-file was supplied, so the
audit_seals record (accepted audit losses) cannot be authenticated)`, `first broken id: 7`, `Accepted audit losses (seals): 1
recorded, authenticated: false`.

The running server on the sealed database (`keyorix audit verify`, exit 4; `--full` prints the same `sealed:` line):

```text
Audit chain: SEALED
  chained events:   27
  unchained events: 0
  head id:          28
  head hash:        <64 hex characters>
  checkpoint:       checked against a signed in-DB checkpoint (on-box truncation detection)
  this check:       rows 27..28 after signed checkpoint #3 (complete: true)
  full re-walk:     every row through id 28 re-hashed, completed 2026-11-22T01:32:17.009424Z
  sealed:           the audit chain is sealed: a loss of audit events was accepted with the checkpoint key (seal #1 at 2026-11-22T01:32:00Z by ops: 1 event(s) between audit event #5 and #7 (INC-12)). The rows that remain verify; the chain is not whole and is never reported valid again (docs/operator/audit-chain-break-runbook.md)
Error: audit chain SEALED: the audit chain is sealed: a loss of audit events was accepted with the checkpoint key (seal #1 at 2026-11-22T01:32:00Z by ops: 1 event(s) between audit event #5 and #7 (INC-12)). The rows that remain verify; the chain is not whole and is never reported valid again (docs/operator/audit-chain-break-runbook.md)
```

### 3c. REPAIRED: a modified row restored from its proven original (#4824)

The verifiers know a fifth verdict, **REPAIRED**: audit rows that were modified after they were
written have been put back to their certified originals, and the modified bytes are kept in a
signed repair record in `audit_seals`. Every row verifies; the chain was tampered with, so it is
never reported valid again. `keyorix-server admin verify-audit` prints `Verdict: REPAIRED` and
exits **5**, listing each repair under `Seal records (accepted audit losses and repaired rows)`
(`--json`: `seal.seals[].kind = "repair"`, the rows in `seal.seals[].rows[]`). The running server
reports status `repaired` (`keyorix audit verify` exits 5), the compliance posture reads
`chain_verified: false`, and `keyorix_audit_verify_seal_records{kind="repair"}` counts the
records. A chain with both an accepted loss and a repair reads **SEALED** (exit 4) and lists both.
A deleted, altered or replayed repair record, a removed `system.audit_row_repaired` event, or a
repaired row changed again reads BROKEN. A verifier older than this verdict reads a repaired
chain BROKEN, never VALID.

`keyorix-server admin audit repair-row` writes a repair (section 7, option 4). If you see
REPAIRED on a deployment where nobody ran one, treat it like any other break and keep the
evidence (section 6): the record names the operator, the approver and the host user.

### 3d. hash_version breaks (audit hash version 3, schema epoch 15)

From schema epoch 15 every row the server appends carries `hash_version` 3, and the hash
covers `machine_identity_id`. Rows from before the upgrade keep `hash_version` NULL. Once
a versioned row exists, every later row must be versioned, so a writer cannot fall back to
the older encoding.

- **NULL after a versioned row, after an upgrade.** On PostgreSQL the first epoch-15
  server installs a trigger that refuses such a row (#6027), so an old replica that kept
  serving during the rollout fails its audited requests instead of writing one; it shows
  up as 503 `audit_unavailable` (v0.97.0) or 500 (v0.96.x) answers and `refusing an audit
  row without hash_version` in the old pod's log, not as a break. A v0.96.x pod's changes
  still commit and lose their audit events (`SECURITY: failed to persist audit event`
  lines in its log); see the upgrade note. A break of this kind therefore means the trigger
  was absent or disabled when the row was written (check
  `SELECT tgenabled FROM pg_trigger WHERE tgname = 'trg_audit_events_hash_version'`; `A` is
  expected, and the next server start reinstalls it), the database is SQLite with an old
  binary started against it by hand, or someone wrote the row directly. Check the row's
  `event_time` against the rollout and which pod wrote it. Stop every old replica now:
  each further row it writes is another break.
  Accepted-loss seals cover only missing rows, `audit repair-row` needs a proven original
  and there is none (the row is genuine, written in the old encoding), and
  `keyorix audit migrate-chain-encoding` refuses a chain that breaks the version rules. So this
  break cannot be repaired in place. Keep the evidence (section 6). The way back is to
  restore the backup taken before the upgrade, which loses everything written since; or
  keep the database and treat it as section 7 describes, with the cause recorded.
- **NULL after a versioned row, no upgrade in progress, or any unknown version.** Someone
  edited the column: treat it as tampering (section 5).
- **Unknown version on a database a newer release wrote.** An older verifier is reading
  it. Re-run with the verifier from the server's release before anything else.

What an operator does during the upgrade (replace every old replica; a rolling upgrade
no longer breaks the chain, the old replicas fail closed until they are gone) is in
[UPGRADING.md §6zzo](../UPGRADING.md#6zzo-audit-hash-version-3-schema-epoch-15-old-replicas-fail-closed-during-a-rollout).

### 3e. RESTARTED: a segment restart closed the broken part of the chain ([ADR-134](../adr-134-audit-segment-restart.md))

A segment restart is the way forward for a chain broken by modified rows that have **no surviving
original** (so `repair-row` refuses) and that no deletion explains (so `accept-loss` refuses).
It closes the current segment with a signed record of it, byte for byte, and opens a new segment,
so that rows written from then on are certified again. The chain is then **restarted, never valid**:
the closed segment stays broken and its rows are not verified. The record is HMAC-signed with the
checkpoint key, like every record in `audit_seals`.

**What is built today, and what is not.** All of it is on `main`; none of it is in v0.97.0 or earlier.
`keyorix-server admin audit restart-chain` (section 7, option 5) verifies and prints the plan and
its digest without `--confirm`; `--confirm --plan <digest>` writes the restart, and
`--resume-seal <digest>` completes one that stopped part way. Built with it: the `RESTARTED`
verdict and exit code 7 in `keyorix-server admin verify-audit`, the online status `restarted`, the
`kind="restart"` metric label and the notice below. **`keyorix audit verify` prints `RESTARTED` but
exits 1, not 7** (the CLI's exit codes stop at 6). The server mints the audit
deployment id on the first start at which the trail verifies (#6065), so the plan step accepts a
trail bound at such a start; a trail that was never bound is still refused (section 7, option 5,
"Prerequisite"). The drill `scripts/drills/restart-chain.sh` exists; no passing run of it is recorded here
yet. A binary without
these reads a restarted chain `BROKEN`: keep the evidence
(section 6) and upgrade every replica and CLI first.

**The notice.** Once the seal row holds a restart record, every response that returns audit events
carries **one** notice naming the closed, broken segments. There is no per-row flag. It reads:

> The audit chain was restarted after a break. Events #1–#1041 belong to closed segment 1,
> BROKEN at #18 (segment restart #1, 2026-12-20). Do not treat the events of a closed segment as
> verified.

| Where | How |
|---|---|
| `GET /api/v1/audit/logs`, `/audit/search`, `/audit/export` | `data.integrity_notice` = `{message, segments[], unauthenticated}`; absent on a chain never restarted |
| gRPC `AuditService.GetAuditLogs` | `integrity_notice` (`AuditIntegrityNotice`: `message`, `segments`, `unauthenticated`), the same content; absent on a chain never restarted |
| gRPC `AuditService.StreamAuditLogs` | response header `keyorix-audit-integrity-notice-bin`, a serialized `AuditIntegrityNotice`, sent once before the first event; a restart needs every server stopped, so a running stream cannot miss one |
| `GET /api/v1/audit/export.csv` | a first line `# <message>`; a spreadsheet shows it as a comment row, so a parser that expects a header on line 1 must skip lines starting with `#` |
| Web, Audit log page | a persistent red banner above the list; the page's own CSV download carries the same first line |
| `keyorix audit logs`, `audit search`, `audit export` | one line `audit integrity notice: ...` on **stderr**, once per command; stdout stays the events, so a pipe or `--json` stays parseable |
| Evidence pack (`keyorix compliance export`, `GET /api/v1/compliance/evidence`) | `segments[]` and `integrity_notice` |

The notice is read from the signed records themselves, on every request. A record that does not
authenticate under the current checkpoint key (or no checkpoint key on the server) gives a notice
that **names no range** and says the segments cannot be named (`unauthenticated: true`): it never
falls back to naming a range from an unsigned record, and never to saying nothing. A closed segment
that retention purged whole is no longer named. A response that cannot read the seal row is an
error (HTTP 500, gRPC `Internal`; a stream fails before its first event), not a response without
the notice.

The notice is **not** in SIEM delivery, in the secret audit trail (`/api/v1/secrets/{id}/audit`),
project activity, the RBAC audit log (REST or gRPC `GetRBACAuditLogs`) or the dashboard activity
feed: those read the same rows without it (known limitations).

## 4. Benign causes first

**a. Un-migrated hash encoding.** Only when the reason says the event was hashed with the old audit-hash format (`reason_code` `legacy_hash_encoding`). Preview, then apply in
a maintenance window with no other writers (the migration rewrites every chained row, re-signs
the retention anchor if there is one, and appends an `audit.chain_migrated` event):

```bash
keyorix audit migrate-chain-encoding            # preview, writes nothing
keyorix audit migrate-chain-encoding --confirm
keyorix audit verify --full
```

It refuses a chain that is inconsistent under both encodings, so it cannot be used to paper
over a real break. Over the API the refusal is `409 Conflict` with the reason in `message`
("refusing to re-encode the audit chain: event N's prev_hash does not link ...") and
`details.code` = `audit_chain_reencode_refused`, for the preview and for `--confirm` alike;
it is not a server error, so do not retry it: go to section 5. On a healthy
chain the preview prints `DRY RUN — nothing was written.` with the rows it would migrate.

**b. A copy that is not the database.** A SQLite file copied without its `-wal`/`-shm`, a
backup mounted from the wrong date, a replica that has not caught up: all look like
truncation. Re-copy correctly and re-run before concluding anything.

**c. A key that changed.** `rotate-kek` and `migrate-provider` change the KEK-derived
checkpoint key, and since AUDIT-ROTATE-TRANSITION-1 they carry the audit state over and
write a fresh checkpoint under the new key (key-rotation-runbook.md section 5). What follows
applies to a key change by an older binary, where checkpoints signed before it no longer
verify under the new key. Online, that reads as "does not verify under the current signing key ... a KEK-provider
migration occurred and no fresh checkpoint has been written yet", and a checkpoint write
under the new key (the scheduler, or `keyorix audit checkpoint`) re-baselines it, provided
the chain itself walks clean. Offline, `verify-audit` reports the same mismatch as BROKEN when the key you
supply is not the one that signed the newest checkpoint and high-water mark, so compare the key
version on the `Checkpoint:` line with your rotation history before reading it as tampering.
After a key change by the current binary, verify with the new key and pass the old one with
`--previous-checkpoint-key-file` (section 8). See
[key-rotation-runbook.md](key-rotation-runbook.md).

On an install that has had a **retention purge**, a key change that did not carry the state
over (an older binary) also leaves the retention anchor signed under the old key. The online
walk then ignores it, needs genesis and reads broken, and a fresh checkpoint does **not** clear
that: the checkpoint write refuses the broken walk. A rotation with the current binary re-signs
the anchor and is not affected (RECOVERY-OPTIONS-1 F2, `TestAuditKeyTransition_PurgedInstallStaysValid`).
After an older-binary rotation on a purged install, rotate back to the previous passphrase with
the current binary, then rotate forward again with it. `admin audit accept-loss` refuses this case:
it is a key mismatch, not a lost row.

**d. An older binary.** After a retention purge, anchors use the v2 layout (`retanchor-v2`).
A server older than that release reports the chain broken (`docs/CONFIGURATION.md`,
`audit_checkpoints`). Do not downgrade after a purge; upgrade the verifier.

The same holds during a rolling upgrade of several replicas on PostgreSQL. With
`audit.anchor_publication.dir` set, every retention purge on the new binary that reaches into the
chained rows writes the `v4p` anchor (`internal/core/audit_retention.go`,
`internal/core/audit_retention_anchor.go`), which a replica still on the previous release cannot
parse: that replica reads the chain as BROKEN. **Do not run an audit purge
(`POST /api/v1/admin/jobs/purge-audit-logs`) until every replica runs the new release.** Nothing
schedules the purge, so no setting needs to change. The PostgreSQL layout trigger
(`internal/storage/store/audit_retention_anchor_trigger.go`) refuses an older binary's v2 write over
a `v4` value, but it checks only the tag and is not a substitute for waiting; the wording and the
limits are in this release's upgrade note on published audit anchors.

**e. A restored older state.** `admin restore` refuses an archive behind the host's
`.audit-highwater-witness` file, the destination database, or the newest anchor in the configured
`audit.anchor_publication.dir` or a directory passed with `--anchor-dir`, unless `--allow-rollback` is given, and then records an
`admin.restore_rollback_override` event naming the newest audit event this host knew of and the archive's own head (audit event ids skip, so the difference is not a count of events). Search the
trail for that event, and ask who restored what.

**f. A purge during a long online verification.** A retention purge takes no lock that a
chain walk holds. On a chain longer than one walk batch (1000 events), a purge that lands
while a walk from the chain start is part way through (`keyorix audit verify --full`, the
rolling re-walk, a checkpoint write, the accept-loss re-seal) removes rows ahead of it, and the
chain would read "prev_hash does not link to the preceding event" although nothing was lost.
Since #3944 (AUDIT-WALK-TAILS-1 for the checkpoint write and the re-seal) those walks re-read
the signed retention anchor on that failure and, only if a sanctioned purge moved it, walk the
chain once more from the new anchor; the result counts the purged events. A reason that begins
"after walking again from the retention re-anchor at audit event #N" is that second walk
failing: the purge was not the cause, go to section 5. A delete outside a purge never moves
the anchor and stays BROKEN. A server older than that fix, and the tail check from the latest
checkpoint, do not walk again: once the purge job has finished (its `system.audit_purge`
event is in the trail), run `keyorix audit verify --full`. It clears a failure recorded during
the purge if the chain is sound (section 1); a break it repeats on a quiet database is real.
The offline `keyorix-server admin verify-audit` is not affected on the configured database:
it holds the exclusive admin lock, so no server (and no purge) runs alongside it.

**g. The database is behind its host witness at start (SQLite).** The server compares the
database with `.audit-highwater-witness` before it serves anything and at every checkpoint write.
A reason `the host's high-water witness file ... certifies N events through #X, the database only
M through #Y` (or `... now has a different hash`, or `... accepted audit loss(es) ...`) means
the database holds less than it had when the witness was last written. Two causes look the same:
an older copy of the database put back (section 4e: a sanctioned `admin restore --allow-rollback`
resets the witness and never reads this way), or committed transactions lost when SQLite could
not replay a damaged write-ahead log after a crash or power cut (it stops at the first bad frame
and drops everything after it without an error). The server keeps running and serving; BROKEN
does not refuse requests. What to do:

- Keep the evidence (section 6) before any restart, including the `-wal`/`-shm` files if any are
  left and the witness file.
- Do not trust revocations, deletions, suspensions and role changes made since the checkpoint
  the witness was written at (its head event id is in the reason): compare the trail with your
  SIEM copy or the audit anchors (`admin verify-audit --anchor-dir`) and re-apply what is
  missing.
- Rotate the credentials and secrets those changes were meant to protect.
- Check the disk (`smartctl`, kernel log) before trusting the host again.
- The failure is sticky. A clean full verification does not clear it while the witness still
  certifies more than the database (a rolled-back database walks clean); it clears once the
  witness agrees again: after `admin audit accept-loss` records the loss, or after a sanctioned
  `admin restore --allow-rollback` resets the witness.

## 5. Tampering or crash-truncation

A verifier proves *what kind* of evidence is there, not who caused it.

| You see | Reading |
|---|---|
| A content or linkage break (`first broken id` set), a forged-looking checkpoint or high-water signature with the **right** key | Treat as tampering until disproved. A database crash does not rewrite a row's hash or break its link: each append is a single database transaction, serialised under a lock. If it follows a disk or storage fault, say so, but keep the incident open. |
| Only truncation: linkage inside the surviving rows is intact, the chain is shorter than a signed checkpoint or the high-water mark certified | Either rows were deleted from the tail, or the database went back in time. Decide with the infrastructure timeline: a restore, a snapshot revert, a PITR, an unflushed volume. |
| An anchor from before the incident (`--anchor`, or `--tsa-roots`) that the current chain **contradicts** | The history before the anchor's time was changed; independent of the host. |
| An anchor that the chain **satisfies**, plus truncation after it | Rows after the anchor's time are missing or the state rolled back to a point after it; the window is the anchor time to the incident. |
| `INDETERMINATE` only | Nothing is proven broken; fix what the report says it could not authenticate (key, anchor) and re-run. |

Rolled-back state is a security event even when benign: revocations, suspensions and role
changes made after the restore point are not in the restored database (SELF_HOSTING.md §5).
Re-apply them from the audit export you kept, and review recent logins.

## 6. Evidence to keep

Keep it together, read-only, with a `sha256sum` of each file, and note who held what and when.

- The database copy (section 2), including `-wal`/`-shm` for SQLite, and the host's
  `.audit-highwater-witness` (sibling of the database; it is not in backups).
- Every `verify-audit --json` output, with and without the key, with and without anchors. The
  `not_proven` array is part of the evidence: paste the whole object, not just `verdict`.
- The `keyorix audit verify --full --json` result, and the server log lines from the
  scheduler (`Audit-checkpoint error:`, `Audit rolling verification:`).
- The events around the incident, from the trail itself:
  `keyorix audit logs --event-type system.audit_chain_verification_failed`,
  `... --event-type admin.restore_rollback_override`, `... --event-type admin.recover_admin`,
  and a window with `--since` / `--until`; `keyorix audit export --since <time> --all` gives
  NDJSON for a SIEM. Treat these as secondary evidence: the database copy is the primary.
- Every exported checkpoint (`export-checkpoint` file) and TSA token you hold, and where each
  was stored.
- The key-rotation, restore and upgrade history for the host, and PostgreSQL/hypervisor logs
  for the window (restores, PITR, snapshot reverts, who held database credentials).
- Delete the exported checkpoint key (`checkpoint.key`) after use, or store it with the offline
  auditor's media, never on the audited host.
- Before sealing a break (section 7, option 3), compute the digest `accept-loss` records as
  `--evidence-sha256`. Take one SHA-256 over the evidence you keep, for example a manifest of the
  per-file digests: `sha256sum keyorix.db* verify-audit-*.json > evidence.sha256` and then
  `sha256sum evidence.sha256`. The seal pins that digest; keep the files it names.

## 7. Containment and the "re-anchor" question

What exists, and none of it repairs a break:

- **Retention re-anchor.** A sanctioned retention purge records a signed anchor for the new
  earliest row, so a purge is not a break. It is written by the purge job, not by an
  operator command.
- **`keyorix audit migrate-chain-encoding --confirm`.** Re-derives hashes and re-signs the
  retention anchor, for the old-encoding case only.
- **A fresh checkpoint under a new key.** After a KEK change (section 4c) when the chain
  itself is sound.
- **A fresh external anchor.** Once the cause is resolved, write a checkpoint, then export it
  to write-once media held off the host:

  ```bash
  keyorix audit checkpoint
  keyorix-server admin audit export-checkpoint --output /media/anchor/checkpoint-$(date +%F).json
  ```

  `export-checkpoint` refuses an existing `--output` path and fails if no checkpoint has been
  written yet.

For a **genuine** break there are three options. They are the security owner's call, and none
deletes the evidence. While a break stands, every checkpoint is refused, so **new** tampering
after the break is not notarised: decide soon.

1. **Keep running on the same database.** The break stays in every future report as the first
   broken id; the sticky alarm stays on; checkpoints stay refused. Record the decision.
2. **Stand up a clean database from a known-good archive** (`keyorix-server admin restore`, see
   [AIRGAP_RUNBOOK.md](../AIRGAP_RUNBOOK.md)), keep the broken one offline as the exhibit. The
   restore runs `verify-audit` itself and fails on BROKEN. Expect `--allow-rollback` and the
   revocation caveat in section 5. The restore reads the configured `audit.anchor_publication.dir`
   with or without a flag; any other directory of `export-checkpoint` files is passed with
   `--anchor-dir` (repeatable, one per replica's directory copied to this host): the restore
   authenticates each anchor with the archive's checkpoint key, prints `anchors read from:`, and
   refuses an archive behind the newest one, naming the file. A missing or unreadable directory,
   one the restore writes into (the database's or a key file's directory), an empty
   `--anchor-dir`, or an empty configured directory while the archive's trail records
   `system.audit_anchor_publication_enabled` (or, after a retention purge removed that event, its
   signed retention anchor carries the event's id; since 2026-12-26), refuses. So does, since
   2027-01-01 and with no `--allow-rollback` override, a configured directory that holds files of
   which none is signed under the archive's checkpoint key version while the archive shows
   publication was on (`none of the N files in the anchor directory ... is signed under this
   archive's checkpoint key`): the server would read that directory `BROKEN` at its first start.
   Move those files out of the anchor directory and keep them as evidence, then copy this
   deployment's anchor files back (or mount the directory that holds them) and run the restore
   again. Two cases are not refused, as the server reads them `not_proven`: an archive whose seal
   record fails its signature (the restore's own verification refuses it with that reason), and
   an archive taken right after `rotate-kek` whose directory still holds only anchors under the
   replaced key (before the first anchor under the new key was published). Otherwise files
   under another key version or that do not parse are listed and not counted, except that a file
   under another key version whose head id is past the archive's newest event refuses as
   INDETERMINATE (the archive may be a rollback across a key change; since 2026-12-26). If you
   restore past it deliberately with `--allow-rollback`, move that file out of the anchor
   directory once the rollback is accounted for and keep it as evidence: a server on the
   restored database reads `not_proven` for as long as an earlier-key anchor names an event the
   database does not hold (or holds with another hash). With
   `--allow-rollback` the restore never moves or deletes an anchor: the newer anchors stay, and
   the warning says `the anchors in <dir> certify N events beyond this archive: after the
   restore, accept the loss with admin audit accept-loss`. Do that next (option 3, naming the
   anchor's head as the truncation): a server started on the restored database with
   `audit.anchor_publication.dir` set to that directory reads `BROKEN` at start (ADR-127 step 3);
   without the key it reads `VALID` on its own, and only the next `accept-loss` or `admin restore`
   with the directory sees the anchors above the database.
3. **Seal the loss and continue** (`keyorix-server admin audit accept-loss`). The loss is
   accepted with the checkpoint key and recorded in the chain, in a signed seal record and in the
   signed verification state. Checkpoints resume for the rows written from then on. The chain
   reads **sealed** from then on, never valid again. Only for rows that are **gone**: a gap (the walk
   breaks at the first row after the lost ones) or a tail truncation that a signed checkpoint
   proves. It refuses the pre-#1452 encoding (4a), a key mismatch (4c), an unauthenticated
   store, an untrusted verification state and an altered earlier seal. It also refuses a
   modified row, as far as signed evidence can show one:
   - a resume row that does not recompute;
   - a break with no id missing (the row before it was rewritten);
   - a certification signed while the rows before the gap existed that still counts every
     row (nothing was lost);
   - any row whose hash differs from what a signed checkpoint (every one in
     `audit_checkpoints`, not only the latest), the high-water mark, the retention anchor,
     the signed verification state, the host witness, an earlier seal or `--anchor`
     certified for it.

   The entry hash is unkeyed, so a writer who rewrites rows and recomputes their hashes is
   caught only where something signed pinned them. The plan lists the surviving rows before
   each gap that nothing signed pins (`unauthenticated: audit events #a through #b ...`). The
   seal records them (`unpinned`), and `keyorix-server admin verify-audit` prints them under
   each seal (`unpinned: audit events #a through #b ...`; `unpinned` in `--json`). Compare those rows with your backup or an off-host anchor
   before you confirm. An older checkpoint deleted along with the rewrite cannot be told apart
   from one never written: those rows then read as unauthenticated, not as refused.

   With the server stopped (every replica), after the evidence in section 6:

   ```bash
   # what will be accepted (writes nothing; exits 1 with "nothing was written")
   keyorix-server admin audit accept-loss --first-broken-id <id from verify-audit> \
     --operator "<your name>" --reason "<incident or ticket, no secrets>" \
     --evidence-sha256 <digest from section 6> [--anchor /media/anchor/checkpoint-<date>.json] \
     --config ./keyorix.yaml
   # the same with --confirm to write it
   ```

   - `--first-broken-id` is the id `verify-audit` reports as first broken (repeat it for several
     gaps), or for a truncation the missing certified head. A wrong id is refused.
   - `--anchor` binds the acceptance to an `export-checkpoint` file taken after the lost rows
     existed. It must authenticate under the checkpoint key and cover the lost range, and it
     measures the loss. `--anchor-sha256` only records the digest of one kept elsewhere;
     `verify-audit --anchor <that file>` checks it later (below).
   - It writes the seal record, **one** `system.audit_loss_accepted` event, a fresh checkpoint
     and high-water mark of what survives, and the verification state, in that order. If it stops
     part way the chain reads broken until the acceptance is completed. Its error prints the
     record digest it was writing (`--resume-seal <digest>`). Run the command again
     **without** `--confirm`: the resume plan says when the seal was recorded, by whom and why,
     and prints the record digest, which must be the one the error printed. If you no longer
     have the error, take the digest from the plan. Complete it only if you started that acceptance yourself,
     with `--resume-seal <that digest> --confirm`. A resume never writes without
     `--resume-seal`, even with `--confirm` (it exits 1 with "nothing was written"), so a
     habitual re-run cannot complete a record you did not read. A resume of a seal you did not
     just run is a rollback of the database until proven otherwise (section 8).
     A resume binds to the chain its plan read: if an audit row is appended between the plan
     and `--confirm` (a running server writes them), the apply refuses with "the audit chain
     changed since the plan was made: audit event #N was appended after #M" and writes
     nothing. Run the plan again (it now reads the new rows) and confirm that one.
   - `--reason` and `--operator` are stored in the audit chain. Put no secrets in them.
   - On SQLite the plan also reads the host's `.audit-highwater-witness`. A witness that
     authenticates under the current seals counts in "certified before the loss" (it is the one
     certification outside the database, so it still counts rows after an in-database rollback
     of the metadata), and the plan prints a `host witness file: ... confirming LOWERS it` line
     when the acceptance will lower it. If its certified head is gone, name that id as well (the
     plan refuses until you do, so the seal records the tail loss). The apply re-reads the
     witness before it writes anything and refuses if it now certifies more than the plan named.
     A witness that claims the current key version but fails its signature is refused as
     garbled or replaced (only one under the previous key version is a pre-key-change witness,
     which the acceptance replaces). If a resume refuses because the witness certifies more
     than the unfinished record names, re-running cannot help (the record cannot change):
     compare the trail with an off-host anchor, and only if it accounts for those rows move
     the witness file aside and run the resume again.
     A witness signed under a seal list the database does not hold (more seals, or another list
     of the same length) is refused as a rollback of the database, seal record included
     (section 8).
   - On every backend, and the only witness on PostgreSQL: the configured
     `audit.anchor_publication.dir` is read whether or not a flag is given (empty while the trail
     records `system.audit_anchor_publication_enabled` or the signed retention anchor carries its
     id after a purge, or unreadable: refused); pass any other
     directory your scheduled `admin audit export-checkpoint --output <dir>/<new name>.json` runs
     fill with `--anchor-dir <dir>` (repeat it for each replica's directory, copied to this
     host). The newest file that
     authenticates under the current key and seal list counts in "certified before the loss" as
     the witness does; if its head is gone, the plan refuses until you name it and says which
     file certifies it. The plan prints `anchors read from:` and, per directory, how many files
     authenticate, how many are from before an earlier accepted loss, how many are signed under
     another key version, and which entries are not anchors and why: these are notes, not a
     refusal on their own. Since 2027-01-01 the command refuses, before `--confirm` is read, a
     configured directory that holds files of which none is signed under the current checkpoint
     key version while the trail records the publication marker (`none of the N files in the
     anchor directory ... is signed under this database's checkpoint key`): a seal would publish a
     fresh anchor into that directory and hide that its anchors were replaced. Move those files out
     of the anchor directory and keep them as evidence, copy this deployment's anchor files back,
     then run the command again. A seal record that fails its signature is refused with that
     reason instead, and the window right after a key change (only anchors under the replaced key,
     none under the new key recorded yet) is not refused. A directory that is missing or unreadable, or a file in it that cannot be read,
     refuses, naming the path. A file that claims the current key version but authenticates
     under no seal list the database holds refuses as a rollback (or an altered file). The
     command never writes there: after `--confirm` it prints `export a fresh anchor into <dir>
     now`, because until you do the newest anchor is from before this seal. With
     `audit.anchor_publication.dir` (ADR-127) set to that directory, the server publishes a fresh
     anchor with its next checkpoint after the seal; export one by hand only without the key or
     if you need it before that checkpoint. This command still reads a directory only when you pass it.

   Afterwards:

   | View | Reads |
   |---|---|
   | `keyorix audit verify`, `GET /api/v1/audit/verify`, posture | may read `not_proven` briefly (while the server has no trusted verification state), then `sealed` (`state_reason` names each seal); the first read after a start was already `sealed` on PostgreSQL and SQLite (2026-12-02); `valid` is false |
   | `keyorix-server admin verify-audit --checkpoint-key-file ...` | `Verdict: SEALED`, exit code 4, the seals listed; without the key, BROKEN (a seal is only trusted with the key) |
   | Deleted, altered, moved or replayed seal record, removed seal event, rows removed or put back around the gap | BROKEN, on both verifiers (except a rollback that reads as an unfinished acceptance, section 8) |

   `verify-audit` lists each seal with the rows it recorded as `unpinned` and the anchor it
   names. Pass the anchor file you kept with `--anchor`: the run takes its SHA-256, the same way
   `accept-loss` does, and compares it with the seal's digest. For a seal accepted with
   `--anchor-sha256`, this is the first time anything checks that file. For example, a gap
   after #3 accepted with `--anchor-sha256`, verified with that file:

   ```text
   Verdict: SEALED
   ...
   Accepted audit losses (seals): 1 recorded, authenticated: true
     seal #1 at 2026-11-04T15:55:43Z by ops: 1 event(s) lost; reason: INC-12; evidence sha256 ff661f5c...
       gap after #3, resuming at #5
       unpinned at acceptance: audit events #1 through #3 (nothing signed pinned them; a rewrite before the seal cannot be excluded)
       anchor sha256 ff661f5c... (recorded by digest only): matches the supplied --anchor, which authenticates and covers the lost range
   ...
   External anchor bundle (--anchor):
     sha256 ff661f5c...
     authenticated and cross-checked against the live chain
   ```

   The anchor line ends in one of these (`--json`: `seals[].anchor.check`):

   | `check` | Printed | Meaning |
   |---|---|---|
   | `not_supplied` | `not checked: pass that file with --anchor` | no `--anchor` given |
   | `differs` | `DIFFERS from the supplied --anchor (sha256 ...): that is another file` | another file: find the one the seal names. A **fresh** anchor exported after the seal always reads this (below) |
   | `unauthenticated` | `matches the supplied --anchor, but the file did not authenticate ...` | add `--checkpoint-key-file` (or `--tsa-roots`) |
   | `not_covering` | `matches ..., but it certifies the chain through #N only ...` | the file predates the lost rows and is no evidence for this loss |
   | `matches` | `matches the supplied --anchor, which authenticates and covers the lost range` | the recorded anchor is confirmed |

   The seal's anchor line compares the file you pass with the anchor named **at acceptance**,
   not with the newest one. `--anchor` takes one file per run, so a verification after the seal
   needs two runs: one with the acceptance anchor (`matches`, the seal's anchor is confirmed) and
   one with the fresh anchor exported after it (it authenticates and is cross-checked against the
   live chain). On its own the fresh one prints, under the seal (PostgreSQL and SQLite, 2026-12-02,
   an acceptance made with `--anchor`; the digests are the two files'):

   ```text
   Verdict: SEALED
   ...
       anchor sha256 5372b7de7748... (verified at acceptance): DIFFERS from the supplied --anchor (sha256 a7e656ea00be...): that is another file
   ...
   External anchor bundle (--anchor):
     sha256 a7e656ea00be...
     authenticated and cross-checked against the live chain
   ```

   The verdict stays SEALED and the exit code 4, and the bundle block under it is the one that
   says the fresh file is sound. `DIFFERS` there is not an alarm: keep the acceptance anchor
   with the evidence and pass it too, or the seal's anchor line never reads `matches`.

   None of these changes the verdict or the exit code (4). A digest-only anchor that is not
   `matches`, and every `unpinned` span, are listed under "What this run does NOT prove". The
   `unpinned` rows are the ones to compare with your backup or an off-host anchor.

   Then write and export a fresh anchor (above) and keep it with the evidence. A `rotate-kek` or
   `migrate-provider` carries the seal over; if the seal record cannot be trusted when the key
   change completes, completion stops and signs nothing (key-rotation-runbook.md §5). A restore of an archive taken before the seal
   is refused as a rollback unless `--allow-rollback` is given. An archive taken after the seal
   restores without it: the restore authenticates the archive's checkpoint under the seal records
   the archive itself holds and compares, and writes the witness, under that seal list. The
   backup/restore drill after an `accept-loss` therefore needs no `--allow-rollback` and records no
   `admin.restore_rollback_override` (#5200). `admin recover-admin` never seals:
   it records a break in its event and leaves the decision to this command.

4. **Repair a modified row and continue** (`keyorix-server admin audit repair-row`). For a row
   that was changed after it was written (an `UPDATE` of `audit_events`, or a rewrite with a
   recomputed hash), when you hold a copy of the original. The design and its limits are in the
   [ADR draft](../adr-draft-audit-modified-row-repair.md). The original bytes go back into the
   row. The modified bytes are kept in a signed repair record (`audit_seals`, kind `repair`),
   with one in-chain `system.audit_row_repaired` event. Checkpoints resume. The chain reads
   **repaired** from then on (`verify-audit` exits 5), never valid again (section 3c).

   It needs the master passphrase, the local recovery key (read from stdin, so pass the
   passphrase with `--passphrase-fd` or `--passphrase-file`) and two different names,
   `--operator` and `--approver`. It runs offline only: every server stopped, under the exclusive
   database lock, `--force` refused. No API, gRPC, web or CLI-over-HTTP route reaches it
   (`TestRepairRow_NoOnlineRoute`, `server/admin`).

   This is **not** two-person control. Custody is one secret, the master passphrase:
   - What the inputs prove: whoever ran the repair had the passphrase (without it the record does
     not authenticate) and a valid recovery key.
   - What they do not prove: that two people took part, or that the names are real. The names are
     typed, not authenticated. `keyorix-server admin recovery-key rotate` asks for neither the old
     recovery key nor the passphrase. So one person with a shell on the host and the passphrase can
     rotate the recovery key, receive a valid one, and run the repair alone with two typed names.
   - How to notice it afterwards: a rotation writes an `admin.recovery_key.rotated` event into the
     audit chain ("rotated the recovery key (now generation N, key id RK-XXXXXXXX)") and tries to notify every admin.
     A rotation shortly before a repair is the sign. The repair record stores
     both names and the host user.

   `--original` is the copy the original row is taken from:
   - an `admin backup` archive;
   - a SQLite database file copy;
   - a plain-format `pg_dump` (convert a custom-format one with `pg_restore -f dump.sql`);
   - a JSON row export: one object, an array or NDJSON, with `audit_events` rows keyed by Go field
     names, or the canonical form a repair record keeps.

   The copy's own trust does not matter for the columns the entry hash covers: the row must
   recompute (`store.ComputeAuditEntryHash`) to the hash a signed artifact certified for it. The
   hash does not cover `machine_identity_id` or `request_id`, so no copy proves them: the row keeps
   its current values, and the plan names a `machine_identity_id` the copy holds differently
   ("kept ...: the copy holds ..."). Check that column against your own records. That artifact is a checkpoint, the high-water mark,
   the verification state, the retention anchor, the host witness or an earlier seal. It certifies
   either the row itself, or a row further up when the next row's `prev_hash` links to the
   original. The command refuses, and writes nothing, when:
   - no artifact certifies the row (a row written after the newest checkpoint);
   - the copy does not recompute ("this copy is not the original either");
   - the row is a `system.audit_*` control event, is inside or on the edge of an earlier seal, is
     already repaired, or is missing (a lost row: option 3);
   - the walk with the named rows replaced by their originals still breaks: name every modified
     row with `--modified-id` (repeatable).

   With every server stopped, after the evidence in section 6:

   ```bash
   # the plan (writes nothing; exits 1 with "nothing was written"): per row the certified
   # hash and the artifact that pins it, the current and the original bytes field by field
   printf '%s\n' "$RECOVERY_KEY" | keyorix-server admin audit repair-row --recovery-key - \
     --modified-id <id> --original ./backup-before-the-change.tar.gz \
     --operator "<your name>" --approver "<the recovery-key holder>" \
     --reason "<incident or ticket, no secrets>" --evidence-sha256 <digest from section 6> \
     --passphrase-file /run/keyorix/master --config ./keyorix.yaml
   # the same with --confirm to write it
   ```

   It writes in this order: the repair record, the original bytes, the event, a fresh checkpoint
   and high-water mark, and the verification state. If it stops part way, the chain reads broken
   until the repair is completed. Run it again without `--confirm`, with the same `--original` and
   `--modified-id` (the plan needs them even when every row is restored), and read the plan. Then,
   only if you started that repair, complete it with `--resume-seal <digest> --confirm`.
   `accept-loss` does not complete a repair record. A `rotate-kek` or `migrate-provider` carries the record over.
   `scripts/drills/repair-row.sh` runs the whole path with the real binaries.

5. **Restart the chain in a new segment** (`keyorix-server admin audit restart-chain`, [ADR-134](../adr-134-audit-segment-restart.md)).
   For a break caused by modified rows with **no** surviving original and no signed artifact that
   certifies their original hash, where options 1 to 4 do not apply. **On `main`, not in v0.97.0
   or earlier:** without `--confirm` it plans and writes nothing; `--confirm --plan <digest>` writes the
   restart (section 3e). Run it with the server stopped:

   ```sh
   keyorix-server admin audit restart-chain --expect-first-broken-id 18 \
     --operator "A. Admin" --approver "B. Approver" \
     --reason "INC-1234 rows 18-20 modified, no original" \
     --evidence-sha256 <sha256 of the database copy and of the verify-audit JSON report> \
     --recovery-key - --passphrase-file /run/keyorix/master --config ./keyorix.yaml < recovery.key
   ```

   The plan names the closed segment (its first and last row, the breaks, a digest over every row)
   and prints a **plan digest**; a later `--confirm` must quote it, so the restart records exactly
   what you read. The two names are typed, not authenticated: they are not two-person control, and
   custody is one secret, the master passphrase. The command refuses a chain that is not broken,
   a first broken row other than `--expect-first-broken-id`, a break that is not at a row, only
   lost rows (use `accept-loss`) and rows written by a newer binary. It does not stand in for a
   repair that is still possible: use `repair-row` when an original exists.

   **Prerequisite: the trail must already be bound to a deployment id.** The record and the genesis
   row are bound to one, and the plan reads it from the trail; it never creates it. The id is minted
   in one place only: the start of `keyorix-server` on a release with #6065, once, when the trail
   verifies at that start (`internal/core/audit_deployment_mint.go:3-9`,
   `server/wire_audit_deployment.go:18-27`). A new install gets it at its first start. Every later
   start, every replica and every offline admin command, `restart-chain` included, only reads it.
   When the trail does not verify at a start (a broken chain, a tampered high-water mark, an
   untrusted seal record), the mint is refused, the server still starts unbound, logs `SECURITY: the
   audit trail was not bound to a deployment id; ...` with the reason, and tries again at every
   start (`internal/core/audit_deployment_mint.go:32-36,173-175`, `internal/core/audit_checkpoint.go:324-326`).
   On a trail that was never bound, the plan stops with this message and writes nothing
   (`internal/auditverify/restart_plan.go:25-29,155-157`):

   ```
   segment restart refused: the trail is not bound to a deployment id: the restart record and its genesis row are bound to one
   ```

   What to do when it appears: look in the server log for `audit trail bound to deployment
   sha256:<12 hex>` (bound; then this is not your message) and for the
   `SECURITY: the audit trail was not bound` line (refused, with the reason). Because `restart-chain`
   only plans a chain that reads BROKEN, and the mint refuses a chain that does not verify, a start of
   the server now will not bind this trail. The code has no command and no setting that creates or
   sets the id, and this runbook does not offer a workaround. What remains is the rest of this
   section: options 1 to 4 where they apply, otherwise a restore of a backup whose trail verifies
   (keep the evidence first, section 6). A trail that was already broken before its first start on
   a release with #6065 therefore cannot be restarted with `restart-chain` today.

   **Unfinished restart and `--resume-seal`.** `--confirm --plan <digest>` writes the record and
   the genesis row in one transaction, then the checkpoint, the high-water mark and the witness,
   the anchor publication and the verification state. If a step after the record fails, the
   restart is unfinished and the chain reads broken; the error names the record digest and ends
   with the command that completes it, with this run's `--config` and passphrase flags filled in:

   ```
   The restart record was written: complete the restart (with the server still stopped) by running
     keyorix-server admin audit restart-chain --config ./keyorix.yaml --recovery-key - --resume-seal <record digest> --passphrase-file /run/keyorix/master < recovery.key
   ```

   Fix what failed and run it. `--resume-seal` takes only the recovery key and the passphrase
   (unlike `repair-row`, it takes no `--confirm`, no plan flags and no fresh plan), and it
   certifies the rows written in between. A resume that fails again prints the same command.
   If you no longer have the failed command's output, `admin verify-audit --checkpoint-key-file
   <key>` (server stopped) names the digest: it reads BROKEN, its reason starting "segment restart
   #N is unfinished: run admin audit restart-chain --resume-seal <digest>" (#6169). It does so
   only when the verification state row is present and authenticates under the key; with the
   row missing or garbled it reads BROKEN for that reason instead. The online status names the
   digest as well: start the server (safe in this state: it reads broken and takes no
   checkpoint) and read `GET /api/v1/audit/verify`. While a restart is unfinished, a new one is
   refused unless the new segment is itself broken.

   A completed restart, or a resume, appends a `system.audit_chain_restart_completed` event
   ("Audit chain restart completed") that names the record digest and says whether it was
   `completed by restart-chain --confirm` or `resumed with restart-chain --resume-seal <digest>`.
   If the verification state later loses the restart (an older row put back over it, or the row
   removed), the chain reads broken with "segment restart #N (record <digest>) completed at audit
   event #M, but the persisted verification state does not carry it", not "is unfinished". The
   restart did finish: find out who restored the state row before you run `--resume-seal <digest>`
   to certify it again.

## 8. Gaps in the product today

- **Whole-trail rollback.** Someone with write access to the database and an older copy of it
  (the evidence copy in section 6, or any backup) can put back every audit row, the seal record,
  the checkpoints, the high-water mark and the verification state as they were at an earlier
  point. Everything inside the database then agrees with itself. What `accept-loss` can and
  cannot tell:

  | Rolled back to | SQLite, witness file untouched | PostgreSQL, or SQLite with the witness rolled back too |
  |---|---|---|
  | Part way through a completed acceptance (record and event kept, later rows cut) | Detected if any row certified after the seal is gone: the witness, signed under the seal, certifies it and the resume is refused. Rows written after the last checkpoint were never certified and are not detected | Not detected by the database: it reads as an acceptance that stopped part way. The plan offers to resume it, but nothing is written until you name its record with `--resume-seal <digest>` (the digest is in the plan, run without `--confirm`, and in the error of a run that stopped part way), so read the plan's "recorded ... by ..." line first. A digest from an error you did not see yourself proves nothing |
  | Before a completed acceptance (record and event gone) | Detected: the witness is signed under a seal list the database no longer holds and the plan is refused as a rollback | Not detected: it reads as a fresh, unsealed loss, and a new acceptance would record it again |
  | Before the last checkpoint, no acceptance involved | Raised by the server when it starts and again at each checkpoint write: a `SECURITY: audit high-water at start: ...` (or checkpoint) line, a verification failure with source `witness`, status BROKEN (section 4g). `accept-loss` counts the witness, so naming its missing head as a truncation measures and records the cut rows | Not detected |

  The witness only helps while it is intact: an absent witness is treated as none (it cannot be
  told apart from an install that never wrote one), and a host snapshot that restores the data
  directory restores the witness with it. Against a rollback that includes the witness, or on
  PostgreSQL, the only defence is evidence held off the host: an `export-checkpoint` file
  written after the seal (section 7). Pass it with `--anchor`, or the directory of such files
  with `--anchor-dir`: an anchor exported under a seal the database no longer holds does not
  authenticate and the command refuses (with `--anchor-dir`, as a rollback, naming the file);
  one that certifies rows a rollback before the last checkpoint cut counts, and its head must
  be named. A resume is refused when an anchor under the current seal list certifies rows that
  are gone. Treat a resume of
  a seal you did not just run (check the "recorded ... by ..." line of the plan) as a rollback
  until proven otherwise, and compare the trail with such an anchor before you confirm.

  On PostgreSQL there is no high-water witness file: after a whole-database restore made while
  no server runs, `audit verify`, `audit verify --full` and `admin verify-audit` read `VALID`
  unless `audit.anchor_publication.dir` is set (the server reads the newest anchor at start) or
  `admin verify-audit --anchor-dir` is given.
  `accept-loss` reads the configured directory and those you pass with `--anchor-dir` (step 6 of
  `scripts/drills/accept-loss.sh` runs this on PostgreSQL), and so does `admin restore` (section
  7, option 2). See [known-limitations.md](known-limitations.md), "PostgreSQL has no audit
  high-water witness". Publication by the server and its read at start
  ([ADR-127](../adr-127-published-audit-anchors-rollback-detection.md)) are built since #5249;
  the restore and `accept-loss` readers follow
  [ADR-129](../adr-129-postgres-audit-witness-restore-accept-loss.md).
- An acceptance left unfinished and then a `rotate-kek` or `migrate-provider`: the key change
  does not complete while the seal is pending (nothing is signed against an untrusted seal
  list). Re-run `accept-loss` with the new key, without `--confirm`, then complete it with the
  `--resume-seal <digest>` its plan prints: the key change's record, signed by both keys,
  names the checkpoint and high-water mark the acceptance had not rewritten yet, so the resume
  completes over them, and the next server start completes the key change (#3814). The resume
  still refuses a checkpoint, mark or witness that the record does not name and that does not
  authenticate under the current key (for example one changed after the key change was
  prepared). Finishing the acceptance before a key change remains the simpler order.
- A verification state discontinuity with an intact chain (a deleted or garbled state row, a
  key epoch problem) cannot be accepted: `accept-loss` seals only lost rows (section 7, option 3),
  and those discontinuities stay sticky.
- A tail truncation is sealed against the newest certification the database still holds. If
  rows were written after the truncation on SQLite and reused the lost ids, the certified head
  reads rewritten and the command refuses; seal before restarting the server when you can.
- After a `rotate-kek` or `migrate-provider`, a checkpoint exported before it reads BROKEN offline
  when verified with the **old** key alone (a key mismatch, not tampering; the reason names both key
  versions and says to re-export the key, section 3). With the new key it reads
  VALID and the pre-rotation export stays unauthenticated; add the old key with
  `--previous-checkpoint-key-file` to authenticate it (key-rotation-runbook.md section 5,
  `TestRotateKEK_PreRotationCheckpoint_OfflineVerify` in `internal/encryptionops`). There is no
  per-checkpoint key-version lookup: keep every old checkpoint key with the exports it signed.
- A modified row with no surviving copy of the original, or with no signed artifact that
  certifies its original hash, stays BROKEN: `repair-row` refuses it and the ways forward are
  options 1 and 2 of section 7 (ADR draft §5.5; sealing forged content in place was rejected).
  `system.audit_*` control events are not repaired by any command. The way forward for these
  cases is the segment restart (section 7, option 5, [ADR-134](../adr-134-audit-segment-restart.md)):
  **on `main`, not in v0.97.0 or earlier**: on a binary without it, such a chain stays `BROKEN` and the
  ways forward remain options 1 and 2.
- No documented way to take a consistent evidence snapshot of a broken chain with the product's
  own tooling: this runbook uses file copies and `pg_dump`. `admin backup` does not check the
  chain. On a chain broken by a modified row (`UPDATE audit_events SET description=... WHERE id=18`,
  walked 2026-12-02 on PostgreSQL and SQLite, same result) it exits 0 and writes an archive that
  carries nothing about the break (`Backup written to ./broken.tar.gz (80 table(s), 188 row(s) total,
  2 key file(s))`). `admin restore` of that archive into an empty database loads all of it
  (`Restored 80 table(s), 188 row(s), 2 key file(s)`), then runs its own `verify-audit` and exits 1:

  ```text
  verify-audit on the restored database: BROKEN (event #18's recorded entry_hash does not match the row's contents — the row was changed after it was written)
  Error: the restored database failed automatic audit-chain verification (BROKEN) -- do not trust this restore; run 'keyorix-server admin verify-audit' directly for the full report
  ```

  The rows stay loaded and `verify-audit` on the restored database reads BROKEN at the same first
  broken id (18), so the archive reproduces the break. Do not use such an archive as a
  known-good restore point (option 2 of section 7 needs an archive taken before the break), and
  do not count the exit 0 of `admin backup` as evidence that the chain was sound: run
  `verify-audit` first and record its result with the archive. An archive of a broken chain is
  usable as a second evidence copy to examine in a scratch environment. It holds the key files
  too, so store it like the key material, off the host. It does not replace the file copy or
  `pg_dump` of section 2: those are what this runbook's evidence digest is taken over.
