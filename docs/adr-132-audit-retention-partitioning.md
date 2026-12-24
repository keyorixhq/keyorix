# ADR-132: Audit and access-log retention: chunked purge first, id-range partitions on PostgreSQL

**Status:** Proposed (2026-12-12). It becomes Accepted when Andrei approves this text. No code follows before approval.
**Date:** 2026-12-12
**Design and measurements:** [docs/design/audit-retention-partitioning.md](design/audit-retention-partitioning.md)
**Related:** ADR-029 (audit hash chain), #2639 (contiguous-prefix purge), AUDIT-OUTAGE-LEGALHOLD-1 (#5373), LEGALHOLD-PURGE-LOCK-1 (#5438).

## Context

- Every secret read writes one `audit_events` row (≈ 510 B) and one `secret_access_logs` row (≈ 210 B).
  - At the growth bench's 21 k reads/s that is 15 MB/s, or 1.3 TB/day.
  - Append speed does not depend on table size, which was measured up to 49.5 M rows.
- **The retention purge is the problem.**
  - `PurgeAuditLogs` deletes a contiguous id prefix in one transaction, under the audit advisory lock, so every audit append waits for the whole delete.
  - Measured on PostgreSQL 16 (kpg), it costs 0.41–0.47 µs per row before `VACUUM`. That is ≥ 3.5 s per day of data at 100 reads/s, and ≥ 12 minutes at the bench ceiling, as lower bounds.
  - It writes 56 B/row of WAL without full-page images, which is estimated at about 0.4 KB/row with them.
- `secret_access_logs` has no retention at all.
- Measured on the same rows, an id-range partition is removed by `DETACH` (0.9 ms) plus `DROP` (1.5 ms), with about 8 KB of WAL each, whatever its size.

## Decision (proposed)

1. **Step 1, SQLite and PostgreSQL: chunked purge and scheduled retention.**
   - `PurgeAuditLogs` removes at most `audit.retention.chunk_rows` rows (default 10,000) per transaction.
   - Each chunk is a complete purge as today: the legal-hold check, the audit lock, a contiguous id prefix, the signed retention anchor and the `system.audit_purge` row.
   - New opt-in settings:
     - `audit.retention.days` (floor 7; coverage warns below 365);
     - `audit.retention.access_log_days` (floor 31), for a new access-log purge;
     - `audit.retention.schedule`.
   - Both defaults stay **keep everything**.
   - A health warning fires when free disk covers less than 14 days of growth. It never deletes.
2. **Step 2, PostgreSQL only, opt-in (`storage.postgres.partition_audit`), after a disk-backed rehearsal at 20–50 M rows.**
   - `audit_events` is partitioned **by id range**, with primary key `(id)`, 12–30 partitions over the retention window, two empty partitions ahead and a `DEFAULT` safety partition.
   - A purge first detaches, in one transaction with `lock_timeout`, only the partitions that lie wholly below today's purge boundary, persisting the anchor and the purge row. It drops them in a second transaction.
   - `secret_access_logs` is partitioned **by time range** (primary key `(id, access_time)`) and purged with `DETACH … CONCURRENTLY`.
   - The migration attaches the existing table as the first partition behind a validated `CHECK`, so no rows are copied.
3. **SQLite** keeps step 1 as its equivalent of dropping a partition. The freelist reuses the freed pages, and the file stops growing at the retention window (measured).
4. **Not changed:** the chain format, the retention anchor format and meaning, seals, the verifier contract (online and offline), the SIEM feed and exports, and legal-hold semantics.
   - Every new removal path, including `DETACH` / `DROP`, goes through `refuseUnderLegalHoldInTx`.
   - The #5438 static guard is extended to those statements.

**Correction 2026-12-24 (INFOSEC-DOCS-TRUTH-1), to item 4 above (original text kept):** "the
retention anchor format and meaning" is no longer unchanged on main. The retention anchor is
version 4 and carries `purged_break`: a purge that cuts a chain that was already broken is signed
into the anchor, and a verifier that authenticates the anchor reads the chain as BROKEN
(`internal/core/audit_retention_break.go`, `storage.AuditPurgedBreak`, #5926 closed). That text is
superseded in part by ADR-134 §10.1 rules 1, 6, 7 and 8. A reader who designs the chunked purge from
this ADR alone must start from the v4 anchor, not from the earlier one. The status of this ADR
stays as written; accepting it is the owner's decision.

## Why id range and not time range for `audit_events`

| Measured at 21 partitions (365) | Id range | Time range |
|---|---|---|
| Chain head `ORDER BY id DESC LIMIT 1` | 4 buffers (3) | 61 buffers (1,095) |
| `id > cursor` reads (verifier, SIEM feed) | prune | read every partition |
| Full walk | 273 ms per 500 k rows (1.2 s per 365 k) | 326 ms (4.7 s) |
| Purge semantics | subset of today's prefix delete | partition edges are not the id prefix |

- On the id-range layout the chain head reads only the newest partition's primary key.
- Time-range partitioning forces the key to `(id, event_time)`. The head then becomes a Merge Append over every partition.
- The cost of partitioning by id is coarser retention: a purge can be up to one partition late, never early.
- At 365 partitions every unpruned read plans in about 17 ms and takes 1,099 relation locks, whichever layout is used. That is the reason for the 12–30 partition rule.

## Consequences

- The audit-lock stall changes size:
  - plain table: proportional to the rows purged (today);
  - step 1: about 5 ms per 10 k rows per chunk;
  - step 2: capped at `lock_timeout` (500 ms), with the `DETACH` itself under 1 ms once the lock is granted.
- A plain `DETACH` queued behind a long reader blocks new readers until it times out (measured: 1 s cap with `lock_timeout = 1s`). This is why `lock_timeout` and retry are mandatory.
- Purged-but-not-dropped leftovers can exist after a crash between the two phases. The next run drops them, unless a legal hold is active, in which case it keeps them. Backup refuses while leftovers exist.
- **Published sizing:** database disk = reads/s × (44 MB × audit retention days + 18 MB × access-log retention days) × 1.2. Backups need about three quarters of that per full copy kept. Compression is unmeasured.
- **Recommended retention in the sizing guide:** 400 days of audit and 90 days of access log.

## Unmeasured (to be closed by the step-2 rehearsal)

- 20–50 M rows: kpg's data directory is a shared 3 GB RAM disk, so the runs used 500 k rows per table.
- WAL with full-page writes.
- `DROP` time for partitions of 100 GB or more with large `shared_buffers`.
- Lock-manager contention under concurrent readers.
- The live migration at size.
- `pg_dump` / `pg_restore` of the partitioned table through the product's backup.
- Compressed backup size.

## Alternatives rejected

- Keeping the single `DELETE`.
- Time-range partitioning of `audit_events`.
- pg_partman or TimescaleDB: an extension dependency on air-gapped installs.
- `DETACH … CONCURRENTLY` for `audit_events`: it cannot run inside a transaction, so the anchor and the removal would not commit atomically.
- Automatic default retention: it would delete audit evidence on upgrade.

Details: design doc, section 4.
