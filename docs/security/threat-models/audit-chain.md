# Threat Model: Audit Chain

> Part of [`docs/security/threat-models/`](README.md). Derived from
> [ADR-029](../../adr-029-audit-log-tamper-evidence.md) and
> [`../architecture.md`](../architecture.md) §3 — those documents are the
> detailed design; this is the threat-modeling view of the same
> mechanism.

## 1. System context

Every security-relevant action writes an `audit_events` row, hash-chained
so that modification, deletion, insertion, or reordering of a row still
present in the table is detectable by re-walking the chain. Because a
*shorter, self-consistent* chain (tail-truncation or a genesis re-seed)
still re-walks as valid, three independent, composable mechanisms close
that specific gap — this is the one place in the whole system where the
threat model has to reason about an attacker with direct database
write access as a first-class case, not an edge case.

```mermaid
flowchart TB
    EVENT[Security-relevant action\n(any handler/service)]
    WRITE["Serialized write:\nprocess mutex +\nPostgres pg_advisory_xact_lock"]
    CHAIN[("audit_events\nprev_hash, entry_hash\n(SHA-256, TLV-encoded fields)")]
    CKPT[("audit_checkpoints\nHMAC-SHA256, keyed by\nKEK-derived key (in-memory only)")]
    SCHED[Checkpoint scheduler\n(enabled whenever a signing\nkey is available)]
    VERIFY["VerifyAuditChain /\nGET /api/v1/audit/verify"]
    OFFLINE["keyorix-server admin verify-audit\n(internal/auditverify — independently\nimplemented, not the writer's own code)"]
    ANCHOR[Off-box anchor /\nRFC 3161 TSA\n(--anchor / --tsa-roots)]

    EVENT --> WRITE --> CHAIN
    SCHED -->|periodic| CKPT
    CKPT -. authenticates .- CHAIN
    CHAIN --> VERIFY
    CKPT --> VERIFY
    CHAIN --> OFFLINE
    CKPT --> OFFLINE
    OFFLINE -. ground truth held\noutside this host .-> ANCHOR
```

## 2. Trust boundaries

| Actor | What they can do | What they can't do |
|---|---|---|
| Ordinary authenticated caller | Nothing to the chain directly — only generates events through normal operations | Write, modify, or delete `audit_events`/`audit_checkpoints` |
| DB-level actor (root on the DB, or an admin with DB access) | Modify/delete/insert/reorder rows (detectable by the chain only for an actor who cannot also recompute it; see AUDIT-1 and §4 for the window since the last checkpoint and for what needs an off-host anchor); delete the newest or every checkpoint row, the high-water mark and the verification-state row (each is detected while any one signed trace or the in-chain state marker survives, and the alarm stays after a restart; the one combination that leaves nothing to compare is in §4) | **Forge** a checkpoint that makes a truncated chain verify as valid — the HMAC key is HKDF-derived from the KEK and held only in server process memory, never in the database |
| Host root (file-KEK install) | Everything a DB-level actor can, plus derive the checkpoint key itself (it comes from the KEK, which host root already has) | Nothing beyond what root already implies system-wide — see `../threat-model.md` §5.1 |
| External auditor with exported checkpoint data | Independently verify the chain was not truncated after the export point, without trusting the running server | Verify anything about events *after* their last anchor point without a fresher anchor |

## 3. Threat table

| ID | STRIDE | Description | Mitigation | Evidence link | Residual risk / GAP |
|---|---|---|---|---|---|
| AUDIT-1 | Tampering | A present audit row is modified, deleted, inserted, or reordered. | Detected by re-walking the hash chain — each entry's `entry_hash` covers a fixed-order, length-prefixed encoding of the row's fields plus the previous entry's hash. | ADR-029 | **Not none against a DB-level actor.** The chain is unkeyed, so an actor who can write the database can recompute it. That actor is detected by the signed checkpoints only for rows up to the last checkpoint (default every 24 h; events since the last checkpoint are not covered yet), and a rewrite that also erases every checkpoint trace, or a restore of the whole database, is detected only against an anchor held off the database host (`audit.anchor_publication.dir`, off by default; see §4 and AUDIT-11). `machine_identity_id` and `request_id` are outside the hash by design (ADR-029): changing them is never detected (§4). |
| AUDIT-2 | Tampering | Tail-truncation or a genesis re-seed produces a *shorter, self-consistent* chain that a bare re-walk cannot distinguish from a genuinely short, untampered chain. | Three composable mechanisms: (1) signed in-DB checkpoints, HMAC-keyed from the KEK, refusing a checkpoint over a shorter chain than an authenticated prior one; (2) an off-box anchor (`--anchor`); (3) a third-party RFC 3161 timestamp authority (`--tsa-roots`), needing no shared secret and no trust in this host at all. | ADR-029 §Consequences; `#502` (KEK-vs-DEK derivation fix) | None for the closed case. See §4 for the DB-level-actor residual that remains. |
| AUDIT-3 | Repudiation | An actor denies performing a security-relevant action. | Every such action is audited with actor identity, `actor_type`, and outcome, including impersonation attribution. | [`../../compliance/AUDIT-LOG-PROVISIONS.md`](../../compliance/AUDIT-LOG-PROVISIONS.md) | Retention is bounded only by the operator's own database retention policy — Keyorix imposes no cap and purges nothing on a schedule; an administrator with `system.write` can run an explicit purge of events older than N days (N at least 7, `POST /api/v1/admin/jobs/purge-audit-logs`, audited and refused under a legal hold). Documented operator responsibility, not a gap. |
| AUDIT-4 | Information disclosure | The audit trail itself becomes a secondary leak channel for secret values. | Secret-update audit diffs carry only a `{"value":{"changed":true}}` marker, never the before/after value. Audit-before-disclosure ensures a secret-value read's audit write is confirmed durable *before* the value is released, so a failed audit write can't silently decouple from a successful disclosure. | `../../compliance/AUDIT-LOG-PROVISIONS.md` §3; [`../SECURE-CODING.md`](../SECURE-CODING.md) §4 | None identified. |
| AUDIT-5 | Denial of service / tampering (via race) | `WriteAuditCheckpoint` reachable from three unsynchronized triggers (scheduler, HTTP, gRPC) landing on different HA replicas could commit a checkpoint out of chain-length order, silently missing coverage of events in the interleaving window — even with a fully intact, validly-signed chain. | The whole sequence now runs under `storage.WithAuditCheckpointLock`. | `#300` | **Closed.** |
| AUDIT-11 | Tampering / repudiation | Whole-trail rollback: a DB-level actor restores an older, consistent copy of the whole database (snapshot, older dump, point-in-time recovery, a copy of the SQLite file). Rows, checkpoints, high-water mark, verification state and seals all come from the same moment, so nothing signed contradicts anything else. | A server that runs through the restore catches it (in-memory watermark) and records the failure. Off the host: an `export-checkpoint` file taken after the rollback point, checked with `verify-audit --anchor`. Implemented, opt-in: with `audit.anchor_publication.dir` set the server publishes every checkpoint it writes as such a file ([ADR-127](../../adr-127-published-audit-anchors-rollback-detection.md), #5256) and reads the directory back at start and on every full verification, so a whole-trail rollback made while no server runs reads BROKEN in `audit verify` and `admin verify-audit --anchor-dir`. `admin restore --anchor-dir` and `admin audit accept-loss --anchor-dir` read the same files on PostgreSQL ([ADR-129](../../adr-129-postgres-audit-witness-restore-accept-loss.md), #5197, #5201, hardened in #5243 and #5252). The Helm chart renders a dedicated volume for the directory (#5257, #5264). | `TestRollbackProof_WholeSnapshotRestored_UndetectedOnBox_AnchorCatches` and `TestRollbackProof_WholeSnapshotRestored_UnderRunningServer_Detected` in `internal/auditverify/rollback_proof_test.go` (without the directory: offline and restarted-server verdicts VALID; the after-anchor BROKEN); with the directory: `TestRollbackProof_WholeSnapshotRestored_DetectedWithAnchorDir`, `TestRollbackProof_WholeSnapshotRestoredThenReplayed_DetectedWithAnchorDir`, `TestRollbackProof_ReplayedThenCheckpointed_OlderAnchorStillChecked` (`internal/auditverify/rollback_anchor_dir_test.go`) and `TestRollbackProof_RestoredBeforeSeal_DetectedWithAnchorDir` (`rollback_anchor_seal_test.go`); `TestVerifyAudit_AnchorDir_WholeFileRollback_Broken` (`server/admin/audit_verify_anchor_dir_test.go`) | **Closed only where `audit.anchor_publication.dir` is set; off by default.** Without it a whole-trail rollback is still not detected on PostgreSQL, and on SQLite only the host witness file catches it: the server's next checkpoint and `admin verify-audit` on the configured database read it and report a witness above the database as BROKEN (129-C11, `TestAuditWitness_FileCopyRollbackIsNotMirrored`), which a rollback of the database and the witness together defeats; `admin validate --posture` prints an informational line on PostgreSQL. Not done: the container and live-cluster (Helm) runs are pending the e2e VM; the web UI has no label for the anchor verdict. The anchors are only as strong as the directory's placement: on the same snapshot set as the database they prove nothing, and the server never prunes them (see the operator note under `audit.anchor_publication.dir`). #5016 (tracking issue), #5249 (closed). |

### Proposed: signed checkpoint statements (ADR-116, not implemented)

These rows describe threats ADR-116 (Proposed, RD-AUDIT-CKPT-1) is designed
to close. Nothing below is built. Each row is a GAP until its implementation
PR replaces the cited test with the one that proves the mitigation
(`docs/design-rd-audit-ckpt.md` §13). The cited tests show today's behaviour.

| ID | STRIDE | Description | Mitigation | Evidence link | Residual risk / GAP |
|---|---|---|---|---|---|
| AUDIT-6 | Repudiation | Checking a checkpoint offline needs the HMAC key, and every holder of that key can forge checkpoints. A checkpoint held by an auditor is therefore not evidence against the operator, and the auditor must receive a secret to check one. | Proposed: every checkpoint also writes a statement signed with Ed25519 and ML-DSA-65 (both required); the auditor holds only a pinned key id. | `TestDifferential_ExternalAnchor_WrongVerifierKeyNeverSilentlyValid` in `internal/auditverify/anchor_bundle_test.go` (today: authentication needs the shared key) | **GAP**, ADR-116 not implemented. |
| AUDIT-7 | Tampering | `rotate-kek` / `migrate-provider` change the checkpoint key, so older checkpoints read BROKEN offline unless the old key is kept and supplied (RUNBOOKS-1 gap 5). | Proposed: the signing seed is re-wrapped, not changed, by a KEK rotation; a signing-key rotation writes a key change statement signed by the old and the new key, so old statements verify forever with public keys. Online state across the key change: #3648. | `TestAuditCheckpoint_RotationRebaselines` in `internal/core/audit_checkpoint_test.go` (today: a key change re-baselines, older checkpoints are unverifiable) | **GAP** offline until ADR-116 ships. |
| AUDIT-8 | Tampering | A database-level actor deletes a `pending_audit_events` record (an audit row owed by a revocation or a degraded break-glass activation) before the backfill writes it. Nothing outside the database knew it was owed, so the loss leaves no trace in the chain. | Proposed: each statement commits to the owed set (count and digest of pending id and event digest); a backfilled row carries a hashed `owed_ref`; the verifier requires every listed record to stay listed or appear exactly once in the chain. | `TestRevocationAudit_EffectCommitsAndRowIsOwedNeverLost` in `internal/core/revocation_owed_audit_test.go` (today: the honest path writes the owed row; deletion is not covered) | **GAP**. A record created and deleted between two statements stays invisible; the statement interval bounds the window. |
| AUDIT-9 | Tampering | The audit export carries `prev_hash`/`entry_hash` but not the exact hashed values (actor names instead of ids, `success` without its null state, `diff` re-encoded), so an auditor holding only an export cannot recompute a row's hash and cannot detect a changed field. | Proposed: a chain-exact export format generated from the hash's own field list, with a test that recomputes every exported row. | `TestExportAuditLogs_CarriesChainLinks` in `server/http/handlers/audit_export_chain_test.go` (today: links are exported, field fidelity is not tested) | **GAP**. |
| AUDIT-10 | Tampering | A host administrator who holds the KEK (and so the signing key) rewrites history after an auditor already received a statement or bundle. | Proposed: `keyorix-verify --since` requires the held statement byte for byte; a different signed statement for the same sequence number is reported as a fork with both statements as proof. RFC 3161 receipts over statement bytes bound the time. | `TestDifferential_ExternalAnchor_CatchesTruncation_EvenAfterLocalCheckpointErased` in `internal/auditverify/anchor_bundle_test.go` (today's external-anchor equivalent) | **GAP** until ADR-116 ships. Even then the key holder can sign any history going forward; only an off-host signer constrains them. |

## 4. Residual risks, stated honestly

- **A DB-level actor who can also write `audit_checkpoints` and
  `system_metadata` can neutralize on-box enforcement in exactly one
  way, measured on SQLite and PostgreSQL
  (`TestTruncationProof_*`, `internal/auditverify/truncation_proof_test.go`).**
  Deleting the last rows is caught against the signed checkpoint and the
  signed high-water mark. Also deleting the newest checkpoint row, or every
  checkpoint row, is still caught (the high-water mark holds the certified
  length). Also deleting the high-water mark is caught by the signed
  verification-state row, and also deleting that row is caught by the
  `system.audit_verification_state_initialized` event it left in the chain.
  These stay BROKEN after a server restart; the next checkpoint does not
  re-baseline them away. What is **not** caught on the box: cutting the
  chain back to before that marker event while erasing every checkpoint row,
  the high-water mark and the verification-state row, and recomputing the
  chain from genesis (which also covers a full-length rewrite of a
  certified row). Nothing signed is left to compare: `admin verify-audit
  --checkpoint-key-file` reads INDETERMINATE (`no_signed_trace`, exit 2), not
  VALID, because it cannot be told from an install that never checkpointed;
  the running server does not see it, and the next checkpoint the server
  writes certifies the rewritten chain. Rows appended after the newest
  checkpoint (or verification tick) are not certified yet either. What such
  an actor can never do is forge a checkpoint that makes a truncated chain
  verify as valid. Detection of the uncaught case reverts to an off-box
  external anchor taken beforehand (`--anchor`), which catches it even with
  every local trace erased (ADR-029 "Residual (honest scope)"). Without
  `--checkpoint-key-file` none of the on-box checks run.
- **The unkeyed chain is only evidence against someone who cannot write the
  database.** A database writer without any key can recompute the per-row
  chain from genesis, including for already-certified rows (the chain is
  unkeyed: `internal/config/config_audit.go`, comment on
  `AuditCheckpointsConfig`). The chain alone then reads VALID, and the next
  checkpoint the server writes certifies the rewritten trail. Against such a
  writer the only detection is an anchor held off the database host, up to the
  newest anchor that survives there: `audit.anchor_publication.dir` (off by
  default) or `export-checkpoint` files kept by the operator
  (`verify-audit --anchor`, `--anchor-dir`). Without an anchor, the on-box
  signed checkpoints are the barrier, and they cover only what they were
  written over.
- **Window since the last checkpoint.** Rows written after the newest
  checkpoint can be changed (with recomputed hashes), deleted, reordered or
  extended by a database writer and still verify, in every mode including the
  anchor modes; the server then certifies the result at its next checkpoint.
  The window is "since the last checkpoint": the checkpoint interval, 24 h by
  default (`audit_checkpoints.schedule`).
- **`machine_identity_id` and `request_id` are outside the hash chain.**
  ADR-029 excludes them from the hash on purpose (`computeAuditEntryHash` in
  `internal/storage/store/local_audit_chain.go`, mirrored in
  `internal/auditverify/hash.go`). A database writer can swap or null the
  machine identity of a certified, anchored event and every verifier mode
  stays VALID, while the audit API then reports the changed actor. Until a
  later change puts them under the hash (a new encoding version), treat the
  machine-identity attribution of an event as not tamper-evident. The user
  id, event type, description, time, diff and `actor_type` are hashed.
- **A consistent rollback needs no erasing at all (AUDIT-11).** Putting back
  an older copy of the whole database restores every signed trace as it was,
  so the cases above never fire: offline and on a restarted server the trail
  verifies VALID, and the next checkpoint certifies it. Only a server that ran
  through the restore, or an anchor exported after the rollback point and held
  off the host, sees it. With `audit.anchor_publication.dir` set (ADR-127,
  opt-in) the server writes that anchor itself and reads it back, so the
  rollback reads BROKEN on the next start; without it the case above stands.
- **No full WORM immutability.** This is tamper-*evidence*, not
  tamper-*prevention* — stated as a deliberate design choice in ADR-029's
  own Context section: full write-once-read-many immutability needs
  infrastructure outside the application's control (append-only storage,
  an external notary, a managed immutable ledger), which is exactly what
  the off-box anchor and RFC 3161 TSA options above are for when an
  operator wants that stronger guarantee.
