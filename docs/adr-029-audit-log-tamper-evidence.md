# ADR-029: Audit-log tamper-evidence (hash-chained audit events)

**Status:** Accepted
**Date:** 2026-06-10
**Context:** NIS2 / DORA audit-log provisions; the honest "tamper resistance"
gap flagged in `docs/compliance/AUDIT-LOG-PROVISIONS.md` (checklist row 11).

## Context

Keyorix audit events are stored in the operator's PostgreSQL with no purge and
no cap (retention is unbounded — see the audit-retention coverage API). **Note
(2026-12-18):** this describes the state when the ADR was written. An audit retention
purge now exists; it deletes only a contiguous prefix of the chain (INV-STORE-22,
`internal/storage/store/INVARIANTS.md`, `DeleteAuditLogsBefore` in
`internal/storage/store/local_audit.go`) and the chain is anchored across it. The
remaining integrity gap is **tamper-evidence**: nothing detects after-the-fact
modification, deletion, or reordering of audit rows by anyone with database
access. Auditors (DORA Art. 9-style record integrity) want evidence that the
trail has not been altered, not just that it exists.

Full WORM (write-once-read-many) immutability needs infrastructure outside the
application's control (append-only storage, an external notary/timestamp
authority, or a managed immutable ledger). What the application *can* provide,
self-contained, is **tamper-evidence**: a cryptographic hash chain over the
audit rows so that any modification/deletion/insertion is detectable.

## Decision

Maintain a SHA-256 **hash chain** over `audit_events`. Each event stores:

- `prev_hash` — the `entry_hash` of the immediately preceding chained event
  (or a fixed genesis constant for the first chained event).
- `entry_hash` — `SHA256( canonical(event fields) ‖ prev_hash )`.

Because each entry's hash binds the previous entry's hash, altering any field of
any row, deleting a row, inserting a row, or reordering rows breaks the chain at
that point and is detectable by re-walking it.

### Canonical encoding

**Corrected 2026-09-07**: this section originally described the encoding as
null-separated. It is now length-prefixed (TLV), a later fix closing a field-
boundary injectivity gap a pure separator can't close (two different field
splits could otherwise hash identically) — see
`TestComputeAuditEntryHash_FieldBoundaryCollisionRejected`
(`internal/storage/store/local_audit_chain_test.go`). `entry_hash` is
computed over a **fixed-order** encoding of the
semantically meaningful fields: `prev_hash`, `event_type`, `user_id`,
`secret_node_id`, `project_id`, `ip_address`, `description`, `success`,
`event_time`, `diff`, `impersonated_by`, `acting_as`, `impersonation`,
`actor_type`. The DB-assigned `id` is **deliberately excluded** — it is not
known before insert, and chain linkage already pins each row's position.

`machine_identity_id` and `request_id` are **deliberately outside the chain** as well:
`audit_events.request_id` (the server-minted id of the request that wrote the row, joined
with that request's log lines) is advisory, so a database writer can set, change or clear it
without verification noticing (`docs/specs/audit-request-id.md` §5; pinned by
`TestAuditEntryHash_IgnoresRequestID` and `TestVerifyAuditChain_MixedRequestIDs_AndEditIsUndetected`).
Confirm any join on a request id against the hash-covered fields of the row.
For `machine_identity_id` this holds only for rows with `hash_version` NULL: see the
amendment "hash version 3" at the end of this ADR (accepted 2026-12-22, built 2026-12-23).

`event_time` is encoded as **Unix microseconds** (`UnixMicro`), and the stored
`event_time` is truncated to microseconds before both hashing and insert. This
is required for correctness: PostgreSQL `timestamptz` has microsecond precision,
so a nanosecond-precision `time.Now()` would not round-trip and verification
would fail for every row. Truncating up front makes the stored value exactly
equal to the hashed value on both Postgres and SQLite.

### Serialization (correctness under concurrent writers)

Audit events are emitted from detached goroutines, so appends are concurrent. A
hash chain requires the read-previous-hash + insert to be atomic. The write is
therefore serialized:

1. A process-level mutex on the storage handle (covers the common single-writer
   self-host topology and SQLite, which serializes writes anyway).
2. Inside a DB transaction, a PostgreSQL **transaction-scoped advisory lock**
   (`pg_advisory_xact_lock`) guards the critical section across processes for
   multi-instance Postgres deployments (no-op on SQLite).

The transaction reads the current chain head (`entry_hash` of the highest-`id`
row), computes the new `entry_hash`, and inserts — all under the lock.

**Appends inside a business transaction (AUDIT-MUTATION-TX-1).** Secret create,
update, rotate, rollback and delete (folders included) append their audit row
through the transaction-scoped store, as the last statement of the mutation's
own transaction, so the change and its row commit together or not at all; a
failed append rolls the mutation back and fails the request
(`internal/core/secret_mutation_audit.go`). The chain stays in commit order: on
PostgreSQL the append takes `pg_advisory_xact_lock(KEYAUDIT)` inside that
transaction, so every other append (the group-commit flusher included) waits
until it commits or rolls back, and the head it read is still the head when it
commits; on SQLite every transaction is `BEGIN IMMEDIATE`, so the writer lock is
held from the first statement. Because the lock is held to COMMIT, nothing may
run between the append and the COMMIT. Such a transaction never inherits
`audit_durability: standard`'s `SET LOCAL synchronous_commit = off` (ADR-112
Amendment 3): it commits durably, audit row included.

### Verification

`VerifyAuditChain` walks events by ascending `id` in bounded batches and, for
each chained row, (a) checks `prev_hash` equals the running previous
`entry_hash` (genesis for the first), and (b) recomputes `entry_hash` from the
row's stored fields and checks it matches. The first divergence is reported with
the offending `id` and reason. Exposed as `GET /api/v1/audit/verify`.

Since AUDIT-VERIFY-INCR-1, that endpoint, the checkpoint scheduler, the
on-demand checkpoint and the compliance posture no longer walk the whole chain.
They use a tail check from the latest signed checkpoint, and a rolling full
re-walk spread over the scheduler ticks that keeps its progress in a signed
state row. Every row is still re-hashed at least once per cycle. The full walk
stays available as `?full=true` (a background job) and as the offline
`admin verify-audit`. What each mode proves and does not prove:
`docs/specs/audit-incremental-verification.md`.

### Legacy rows

Events written before this ADR have empty `prev_hash`/`entry_hash`. Verification
treats a leading run of empty-hash rows as an **unchained legacy prefix** (counted,
not failed); the chain begins at the first row written after the columns exist.
New columns are added via additive `ALTER TABLE` guarded by `columnExists`
(never via a full `AutoMigrate` on an existing table — avoids the pgx
double-migration hazard).

## Consequences

- **Detectable**, not **prevented**: an attacker with DB write access can still
  modify rows, but cannot do so *undetectably* without recomputing the entire
  forward chain — and cannot at all if a verified `entry_hash` has been exported
  off-box. ~~Re-anchoring the head to an external notary is a future enhancement.~~ *Corrected by Amendment 2026-12-24: optional RFC 3161 anchoring of each checkpoint is built (`audit.checkpoint_notary`).*
- **On-box re-verification cannot, by itself, detect tail-truncation or a
  genesis re-seed** (clarified 2026-06-13 after an internal audit). Because the
  genesis hash is a fixed public constant and nothing on-box records how long the
  chain *should* be, deleting the most recent N events — or wiping the chain and
  re-seeding from genesis — leaves a shorter-but-self-consistent chain that
  `VerifyAuditChain` accepts. Reorder, insert and middle-deletion remain
  detectable (they break the linkage). Truncation/re-seed detection requires an
  **off-box anchor**, now actually delivered:
  - the verification API returns the chain **`head_hash` + `head_id` +
    `chained_events`**; an external monitor recording these sees the count drop or
    the head move for a known prefix — the truncation signal; and
  - the audit **export** (`GET /audit/export`, SIEM pull) now carries each event's
    `prev_hash`/`entry_hash`, so the off-box observer holds the chain links and can
    prove a later on-box head diverges. (Previously the export omitted the hashes,
    so the "exported `entry_hash` anchors the head" claim was aspirational; it is
    now real.)
  - A **signed/notarised in-DB checkpoint** makes truncation detectable **on-box**
    too — **delivered.** An opt-in scheduler (`audit_checkpoints.enabled`, HA-gated)
    periodically writes an `audit_checkpoints` row recording the verified
    `(chained_events, head_id, head_hash)` plus an **HMAC-SHA256 signature** keyed
    by a key the running server holds in memory but the database/DBA does not —
    it is HKDF-derived from the **KEK** (`encryption.Service.AuditCheckpointKey`,
    info `keyorix-audit-checkpoint-kek-v2`; **#502, corrected 2026-07-05** — it was
    originally HKDF-derived from the DEK, info `keyorix-audit-checkpoint-v1`, which
    meant every routine `RotateDEKWithSweep` followed by a server restart caused
    every existing checkpoint to fail its signature check, so `VerifyAuditChain`
    reported the whole trail invalid until the next checkpoint write re-baselined
    it — a real, if self-healing, false-tamper-alarm on every DEK rotation. Mirrors
    the identical #268 fix for the evidence-signing key: the KEK is untouched by a
    routine DEK rotation and only changes on a rare, deliberate KEK-provider
    migration, so a checkpoint signed before a DEK rotation now stays verifiable
    after one, with no window where `keyorix audit verify` falsely reports
    tampering), so signed checkpoints require encryption enabled. `VerifyAuditChain`
    then verifies the live chain against the latest checkpoint. The checkpoint is
    **authenticated first** (the HMAC covers the fields listed under "Which
    checkpoint fields the HMAC covers" below, so nothing it claims — including
    `key_version` — is trusted until the signature verifies under the current
    key); then a chain shorter than the certified length, or a rewritten
    certified head, flips `valid` to false with a `checkpoint_reason` — catching
    the tail-truncation / genesis re-seed the bare re-walk cannot. A checkpoint row
    altered in any **signed** field (see below) without the key fails the
    signature check and is reported as a tamper signal — there is deliberately no
    unauthenticated *enforcement* field (e.g. `key_version`) a DB-level actor can
    edit to skip enforcement. (Corrected 2026-12-11: this sentence used to say
    "any field"; the anchor columns, `id` and `created_at` are not signed.) A new
    checkpoint is refused over a chain shorter than an authenticated prior
    checkpoint, so a truncation is never silently re-baselined away *(Amendment
    2026-12-24: this holds while that authenticated checkpoint is present; when the
    checkpoint rows are removed or made unverifiable, the next write re-baselines, as
    the "Residual" bullet below says)*. Surfaced as `checkpointed`/`checkpoint_reason` on `/audit/verify` and in
    `keyorix audit verify`.
  - **Checkpoint-write serialization (#300):** `WriteAuditCheckpoint` is reachable
    from three unsynchronized triggers — the scheduler tick, the HTTP
    `POST /api/v1/audit/checkpoint` endpoint, and the gRPC `WriteAuditCheckpoint`
    RPC — which can land on different replicas (HA). Without serialization, two
    overlapping calls could interleave the chain-walk + decide + create sequence
    and commit a checkpoint out of chain-length order: the row with the higher DB
    `id` could end up certifying FEWER chained events than an earlier-committed
    row, so `LatestAuditCheckpoint`'s `id DESC` pick would silently miss coverage
    of events that landed in the interleaving window — a real gap even with a
    fully-intact, validly-signed chain. `WriteAuditCheckpoint` now runs its whole
    sequence under `storage.WithAuditCheckpointLock`, mirroring the per-event
    append serialization above: a process-level mutex for the common single-writer
    topology and SQLite, extended across processes/replicas on PostgreSQL with a
    blocking session advisory lock (`pg_advisory_lock`, distinct from the
    per-append lock key). Unlike the scheduler's own `WithSchedulerLock` (a "try"
    lock that skips a tick on contention), this blocks until free, so an
    operator-triggered write racing the scheduler is serialized, not dropped.
  - **Key rotation:** a checkpoint signed under a superseded signing key cannot be
    re-verified on-box, so after a rotation `verify` fails closed (reports invalid)
    until the next checkpoint write re-baselines under the new key — the scheduler
    does this on its next tick / at startup, and an operator can force it
    immediately with `keyorix audit checkpoint` (`POST /api/v1/audit/checkpoint`,
    system.write). `WriteAuditCheckpoint` re-baselines over an *unverifiable* prior
    checkpoint but still refuses over an *authenticated* truncation. Trusting the
    unauthenticated `key_version` to suppress that alarm was rejected — it would let
    an attacker forge the rotation case to mask a truncation. **Since #502** the
    signing key is KEK-derived, not DEK-derived (see above), so a routine
    `RotateDEKWithSweep` no longer triggers this at all — only a genuine
    KEK-provider migration (ADR-041, a far rarer, deliberate operator action) does.
    **⚠️ Predates `rotate-kek` and the signed key transition; see "Correction 2026-12-24
    (INFOSEC-DOCS-TRUTH-1)" below.**
  - **Residual (honest scope):** enforcement consults the latest checkpoint row.
    A DB-level actor who can write `audit_checkpoints` can therefore *neutralise*
    on-box enforcement — delete every row, or overwrite the latest slot with an
    unverifiable row — which makes `verify` **fail closed** (reports invalid) until
    the next scheduler write re-baselines; if they truncate within that window the
    fresh checkpoint blesses the shortened chain. In all such cases detection
    reverts to the off-box external anchor above (#139): an external monitor that
    recorded `(ChainedEvents, HeadHash)` sees the count drop. What a DB-level actor
    can **never** do is *forge* a checkpoint that makes `verify` return valid over a
    truncated chain — the HMAC key is never in the database. (Enforcing the latest
    *signature-valid* checkpoint rather than the latest row would shrink this window
    further; deferred as hardening.)
  - The anchor is **operator-accessible from the CLI**: `keyorix audit verify`
    (exit non-zero if the chain breaks; `--json` emits `head_hash`/`head_id`/
    `chained_events` for recording) and `keyorix audit export` (NDJSON SIEM pull
    carrying the per-event hashes). A nightly `keyorix audit verify --json` appended
    to an off-box log is the intended way to operationalise the external anchor.
- Audit writes now take a lock + transaction. Audit emission is already
  asynchronous/best-effort and off the request hot path, so the added latency is
  not user-visible.
- WORM/immutability (append-only physical storage) remains out of scope and
  operator-owned; this ADR delivers tamper-*evidence*, moving compliance
  checklist row 11 from "⚠️ Roadmap" to "✅ hash-chained (verification API);
  physical immutability operator-owned".

## Correction 2026-12-24 (INFOSEC-DOCS-TRUTH-1): key change and the checkpoint

The "Key rotation" bullet in Consequences was written before `rotate-kek` and before the
signed key transition (#3648, `docs/design-audit-key-transition.md`, which is a design
document, not an ADR). Two of its sentences no longer describe the commands an operator
runs:

- "`verify` fails closed (reports invalid) until the next checkpoint write re-baselines
  under the new key". For `rotate-kek` and `migrate-provider` this does not happen:
  before any key file is written they verify the chain under the old key and record a key
  transition signed by both keys; after the commit they re-sign the state, the high-water
  mark and the retention anchor, append a `system.audit_key_transition` event and write a
  fresh checkpoint. `keyorix audit verify` reads `VALID` straight after an honest rotation
  (`docs/operator/key-rotation-runbook.md` section 5).
- The KEK "only changes on a rare, deliberate KEK-provider migration". `rotate-kek` changes
  the KEK, and with it the audit-checkpoint key, on the operator's schedule
  (runbook section 1).

The original sentences stay true for a key change that no recorded transition explains;
which regime applies when is stated in the next correction.

## Correction 2026-12-24 (INFOSEC-DOCS-TRUTH-1): two regimes for a changed key

Which behaviour an operator sees depends on whether a signed transition explains the key change.

- **A recorded key transition (`rotate-kek`, `migrate-provider`):** state is carried across. The
  checkpoint, high-water mark, verification state and retention anchor are re-signed under the new
  key, so nothing is re-baselined and `verify` stays `VALID`.
- **No recorded transition (the key changed by other means, or a replica still on the old key):**
  the re-baselining rule of this ADR still applies. A checkpoint write over a prior checkpoint whose
  signature fails and whose `key_version` is superseded re-baselines under the current key, unless
  the high-water mark or the signed verification state contradicts it. A prior checkpoint that fails
  its signature while claiming the *current* key version is not a rotation: the write is refused as
  tampering, and a forged key version that the high-water mark contradicts is detected
  (`internal/core/audit_checkpoint.go`, the block after `LatestAuditCheckpoint`).

`TestAuditCheckpoint_RotationRebaselines`, `TestAuditCheckpoint_TamperedKeyVersionDetected` and
`TestAuditCheckpoint_ForgedKeyVersionHighWaterDetected` (`internal/core`) pass at this commit. The
re-baselining regime is what the original "Key rotation" bullet describes; it is not removed, only
no longer the path `rotate-kek` takes.

## Which checkpoint fields the HMAC covers

**Correction 2026-12-11 (ADR wording item 029-C12; a statement of what the code
does, not a design change).** The Consequences text above used to say the
checkpoint HMAC "covers every field". It covers exactly the canonical string
below and nothing else.

- **Signed input** (`checkpointCanonicalSealed`, `internal/core/audit_seal.go`;
  byte-identical reimplementation `checkpointCanonical`,
  `internal/auditverify/checkpoint.go`, layout locked by
  `TestCheckpointCanonical_ExactByteFormat`):
  - v1, when no accepted audit loss has been sealed:
    `v1 \x00 chained_events \x00 head_id \x00 head_hash \x00 key_version`.
  - v2, when at least one seal exists: `v2 \x00 seal_count \x00
    newest_seal_digest \x00 chained_events \x00 head_id \x00 head_hash \x00
    key_version`. The seal count and digest are not columns of the checkpoint
    row; the verifier takes them from the authenticated seal record before
    checking the signature. The high-water mark in `system_metadata`
    (`audit_checkpoint_highwater`) is signed over the same canonical string.
  - HMAC-SHA256 under the KEK-derived key; the signature is compared with
    `hmac.Equal`.
- **Not signed** (columns of `audit_checkpoints`, `models.AuditCheckpoint`):
  `id`, `created_at`, `signature` (it is the output), and the three
  external-notary columns `anchor_token`, `anchored_at`, `anchor_provider`.
  Editing, clearing or replacing any of them does not fail the HMAC check.
  The anchor token is authenticated by a different mechanism: an RFC 3161
  timestamp over the checkpoint's canonical bytes, checked with
  `notary.VerifyReceipt` against the configured TSA roots when those are
  supplied (`internal/auditverify/verify.go`, `internal/core/audit_checkpoint.go`).
  A token cannot be forged for a different checkpoint, but the HMAC does not
  detect removal of the token or an edit to `anchored_at` / `anchor_provider`.
- Consequence for readers: "no unauthenticated field a DB-level actor can edit"
  holds for every field that *enforcement* depends on (`chained_events`,
  `head_id`, `head_hash`, `key_version`, and the seal binding). It does not hold
  for the anchor metadata or the row's `id` and `created_at`.

## Amendment: `machine_identity_id` inside the hash chain, hash version 3

**Status:** Accepted (Andrei, 2026-12-22). Built 2026-12-23 (AUDIT-HASH-V3-1,
Refs #4824): `internal/storage/store/audit_chain_hash_version.go` and
`internal/auditverify/hash_version.go`, schema epoch 15 (floor 15). ~~Version 4 is
in the registry as BROKEN until ADR-134 builds it.~~ *Corrected 2026-12-28: version 4,
the segment genesis row of ADR-134, is built (`internal/storage/store/audit_chain_hash_version.go:45`,
`internal/auditverify/hash_version.go:39`). The `machine_identity_id` hashing of this
amendment is built and tested (`TestAuditChain_MachineIdentityIDIsHashed`,
`internal/storage/store`; `TestDifferential_MachineIdentityIDIsHashed`,
`internal/auditverify`), so it is not an open amendment.* It supersedes the sentence in
"Canonical encoding" that places `machine_identity_id` and `request_id`
"deliberately outside the chain", **only** for `machine_identity_id` and
**only** for rows with `hash_version` 3 or higher. `request_id` stays outside
the chain. Source: the AUDIT-HASH-MACHINE-ID-1 report (re-check on
`origin/main` `ed0d5f0ea`, 2026-12-11) and the FABLE-AUDIT-SEGMENT-REVIEW-1
review of ADR-134 (finding F13). ~~No code changes with this amendment. The
implementation waits for the audit append path to be free (PERF-AUDIT-LOCK-1,
#5448, and OPT-AUDIT-RT-1 own it today). It lands before ADR-134, which adds
version 4 to the registry below.~~ *Corrected by Amendment 2026-12-24: these
sentences were written before the build; version 3 is built, as the Status line
says.*

**Why accepted (2026-12-22).** ADR-134 (audit chain segment restart) builds on
a row hash version. The number it uses and the NULL rule it widens must be
fixed here first, or the two texts disagree about what "v4" means. Andrei
accepted both texts together, with this one first.

**Problem.** `computeAuditEntryHash` (`internal/storage/store/local_audit_chain.go`)
and `auditverify.ComputeEntryHash` (`internal/auditverify/hash.go`) do not hash
`machine_identity_id`. A database writer can therefore swap or null the machine
actor of a row without `verify` noticing. ADR-092 describes the machine actor
as recoverable from that column; recoverable is not tamper-evident.

**Decision.**

- A new column `audit_events.hash_version`, SMALLINT NULL, on PostgreSQL and
  SQLite. No backfill, no in-place re-hash. From hash version 3 on,
  `machine_identity_id` is part of the hashed input.
- The version comes from the row. `NULL` is a legacy row, verified with the
  current trial of the v2 and pre-#1452 encodings, unchanged. A value in the
  registry below is verified with that encoder only. Any other value is
  BROKEN (fail closed).
- The domain tag means a v3 hash never equals the v2 hash of the same row. So
  setting a v3 row's `hash_version` back to NULL is caught: the recomputed v2
  hash differs from the stored v3 hash. The presence byte means NULL and 0
  hash differently, so nulling the machine actor is caught.
- **Monotonic.** Once a row with any non-NULL `hash_version` appears in id
  order, a later row with `hash_version` NULL is BROKEN, so a writer cannot
  downgrade new rows. (This is wider than "NULL after a v3 row": it also covers
  a NULL row after a version 4 genesis row of ADR-134.) There is no flag day:
  an upgraded server writes v3 from its first append, and a mixed chain
  verifies row by row.
- Rows with `hash_version` NULL were written before v3. Their machine actor is
  recoverable but not tamper-evident. Changing the hash input always requires a
  new version number, and rows are never re-hashed in place.
- **A version value is never reused.** A number in the registry keeps its
  meaning for the life of the format, also after the code that writes it is
  removed. A version that is withdrawn stays in the registry, marked
  withdrawn, and reads BROKEN.
- Unchanged: chain linkage for version 3, checkpoint HMAC bytes, anchors, seals
  and accept-loss (they sign the head hash only, and a v3 head is just a hash);
  restore of an old archive (the column is missing or NULL, so it takes the
  legacy path).

**Version registry.** One table, in the store and in `auditverify`. It maps a
version to its encoder and to the rule for the row's `prev_hash`. The two
implementations are golden-tested byte for byte.

| `hash_version` | Meaning | Encoder | `prev_hash` must equal | Defined in |
|---|---|---|---|---|
| NULL | legacy row | the v2 TLV, then the pre-#1452 encoding (trial, as today) | the previous row's `entry_hash` (or the genesis constant, or the retention anchor) | this ADR, "Canonical encoding" |
| 1, 2 | never written to the column | none | none | reserved, read BROKEN. "v1" and "v2" name the legacy encodings, which are never written as a column value |
| 3 | row v3 | below | the previous row's `entry_hash` (or the genesis constant, or the retention anchor), as for NULL | this amendment |
| 4 | segment genesis row | v3 input with its own tag plus two fields | a value derived from the segment restart record | [ADR-134](adr-134-audit-segment-restart.md) §5.2 |
| 5 | the next row encoding, whatever field it adds | not defined | not defined | reserved. Until an ADR defines it, a row with 5 is BROKEN |
| any other | none | none | none | BROKEN |

**Byte-exact encoding of version 3.** All lengths are unsigned 64-bit
big-endian integers (`u64be`), as in the v2 TLV. The entry hash is the
lowercase hex SHA-256 of:

```text
u64be(len(tag))      || tag                  -- tag = ASCII "keyorix-audit-v3", 16 bytes, no NUL
u64be(len(prev_hash)) || prev_hash           -- the hex string, exactly as v2 writes it
<the v2 tail>                                -- auditEntryHashTail: the 13 v2 fields, unchanged order and form
u64be(9) || presence || u64be(machine_identity_id)
                                             -- presence 0x00 and eight zero bytes when NULL,
                                             -- presence 0x01 and the value when set (0 included)
```

- The tag is the first TLV field of the input, before `prev_hash`. A tag for
  version N is the ASCII string `keyorix-audit-v` followed by N in decimal,
  with no padding, terminator or NUL. Version 4 uses `keyorix-audit-v4` in the
  same position (ADR-134 §5.2).
- The v2 hash input starts with the length of `prev_hash`, a 64-character hex
  string. The v3 input starts with `u64be(16)`. The first eight bytes already
  differ, so no v2 input equals a v3 input.
- The machine identity field always has a length of 9, so its encoding does not
  depend on the value.

**`request_id` is not hashed in v3.** `docs/specs/audit-request-id.md` §5 calls
`request_id` advisory, and `TestAuditEntryHash_IgnoresRequestID` and
`TestVerifyAuditChain_MixedRequestIDs_AndEditIsUndetected` pin it as unhashed.
This amendment covers only the machine actor. An earlier draft said
`request_id` "can get its own v4". That is withdrawn: 4 is the segment genesis
of ADR-134. If `request_id` is ever hashed, it needs a new ADR and takes the
next free version (5 today), with the domain tag `keyorix-audit-v5`.

**Required tests when implemented** (from the report): an old v2 chain verifies
after the migration; a v3 row with `machine_identity_id` swapped or nulled is
BROKEN; a v3 row with `hash_version` set to NULL is BROKEN; a mixed v2 → v3
chain is VALID; v3 followed by NULL is BROKEN; a row with `hash_version` 1, 2,
5 or 6 is BROKEN; restore and verify of an old and a new archive; byte equality
between the store and `auditverify` encoders, with a golden vector that fixes
the tag bytes and both values of the presence byte.

## Amendment 2026-12-24 (ADR-AMEND-1): secret versions, and three corrections

**Secret versions (as built on origin/main, 2026-12-24).** Each change of a
secret's value adds a `SecretVersion` row (`internal/storage/models`) with the next
version number and its own encrypted value; the newest row is the current value.
A version row has no state of its own: nothing marks it active, retired or revoked,
and `read_count` is display only. A rollback (`RollbackSecret`,
`internal/core/versions.go`) does not move a pointer back: it writes a new version
with the old value and audits `secret.rolled_back` in the same transaction, so the
audit trail and the version list both grow forward; rolling back to the current
version is refused. Versions are kept until the secret itself is purged. Test:
`TestRollbackSecret` (`internal/core/rollback_test.go`).

**Corrections in place** (marked where they stand above):

- The external notary is not a future enhancement: optional RFC 3161 anchoring of
  each written checkpoint is built (`audit.checkpoint_notary`, off unless enabled).
  The anchor is best effort: a failed anchor call does not fail the checkpoint.
  Tests: `TestAuditCheckpoint_AnchorsWhenNotarySet`,
  `TestAuditCheckpoint_AnchorIsBestEffort` (`internal/core/audit_checkpoint_test.go`).
- "A truncation is never silently re-baselined away" holds only while an
  authenticated prior checkpoint is present. The "Residual (honest scope)" bullet
  describes the case where it is not; that bullet is the complete statement.
- The hash version 3 amendment said both "Built 2026-12-23" and "No code changes
  with this amendment". The second sentence predates the build and is struck.
