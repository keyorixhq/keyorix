# Audit and access-log growth: retention and partitioning

**Status:** design, companion to [ADR-132](../adr-132-audit-retention-partitioning.md) (Proposed).
**Date:** 2026-12-12. **Session:** PERF-RETENTION-DESIGN-1. No product code changes here.

## Summary

- `audit_events` and `secret_access_logs` are the two tables that grow without bound.
  - Every secret read writes one row to each, about 720 B in total (510 + 210).
  - At the 21 k reads/s ceiling of the growth bench, that is 15 MB/s and 1.3 TB/day.
- Today `audit_events` is only purged on demand (`POST /api/v1/admin/jobs/purge-audit-logs`), with a 7-day floor.
- `secret_access_logs` is never purged.
- The current purge is one `DELETE` of a contiguous id prefix. It runs under the audit advisory lock (KEYAUDIT).
  - Every audit append, and so every audited secret read, waits for the whole delete.
  - On kpg it cost 0.41–0.47 µs per row before `VACUUM`. That puts a one-day purge at the bench ceiling (1.8 G rows) above 12 minutes of stalled appends, as a lower bound.
- Measured on PostgreSQL 16 (kpg), `DROP` of an id-range partition:
  - takes 0.9 ms (`DETACH`) plus 1.5 ms (`DROP`);
  - writes about 8 KB of WAL each;
  - does not grow with the partition's row count.
- **Recommendation, in three steps:**
  1. Chunked purge (both backends), plus an opt-in scheduled retention for both tables. Defaults stay "keep everything".
  2. On PostgreSQL only, partition `audit_events` by **id range** and `secret_access_logs` by **time range**, so retention becomes `DETACH` + `DROP`.
  3. SQLite keeps the chunked purge. Its freelist reuses the freed pages, so the file plateaus at the retention window.
- Partition `audit_events` by **id**, not by time.
  - Time-range partitioning forces the key to `(id, event_time)`. The chain-head read (`ORDER BY id DESC LIMIT 1`) then becomes a Merge Append that probes every partition: 61 buffers at 21 partitions and 1,095 at 365, against 4 and 3 with id ranges.
  - It also loses partition pruning on every `id > cursor` read: the verifier, the SIEM feed and the walk.
- Keep the partition count in the tens.
  - At 365 partitions, every unpruned read plans in 17 ms and takes 1,099 relation locks, of which only 16 use the fast path. That holds for either layout.
- No change to the hash chain, the retention anchor, seals, the verifier contract or the legal-hold rules.
  - Dropping whole partitions that lie entirely below today's purge boundary is a strict subset of what the current `DELETE` removes.

## 1. Today's code (origin/main 42eddc747)

| Area | Behaviour | Where |
|---|---|---|
| Append | Runs under the KEYAUDIT advisory lock. The head is `SELECT id, prev_hash, entry_hash FROM audit_events ORDER BY id DESC LIMIT 1`, inside the insert CTE. The link check reads the top n+1 rows by id DESC. | `internal/storage/store/local_audit_chain_one_flight.go` |
| Purge | One transaction:<br>1. `refuseUnderLegalHoldInTx` (named lock `legalHoldLockKey`, then read the hold);<br>2. `DeleteAuditLogsBefore`;<br>3. persist the signed retention anchor;<br>4. append `system.audit_purge`.<br>Minimum 7 days, on demand only. | `internal/core/audit_retention.go` |
| Delete | On PostgreSQL it takes KEYAUDIT for the transaction. It computes boundary B (the first id with `event_time >= cutoff` or NULL time) and deletes `event_time < cutoff AND id < B`, so it removes **a contiguous id prefix** (#2639, merged 2026-10-04). It counts the chained rows, reads the new earliest row and invalidates the cached head. | `internal/storage/store/local_audit.go:416` |
| Anchor | One HMAC-signed `system_metadata` row. It holds the earliest surviving (id, prev_hash, entry_hash) and the cumulative count of purged chained rows. A restart anchor marks an emptied table. A PostgreSQL trigger refuses a v1 downgrade (INV-STORE-retention-anchor-never-downgraded). | `internal/core/audit_retention_anchor.go` |
| Verifier | Keyset walk `WHERE id > last ORDER BY id LIMIT n`, then `COUNT(*) WHERE id IS NULL OR id <= last` so that every row is held (INV-STORE-audit-walk-every-row). The online walk re-anchors when a purge overtakes it. The offline verifier assumes a quiescent database. | `internal/core`, `internal/auditverify/db.go` |
| Seals | MACed records of accepted losses and repairs. The walk steps over a gap only at the exact rows a seal names. | `internal/core/audit_seal.go` |
| Legal hold | Schedulers skip while a hold is active. The authoritative check is in-transaction, `refuseUnderLegalHoldInTx`, used by all five hard-delete paths. The ordering came from AUDIT-OUTAGE-LEGALHOLD-1 (#5373) and LEGALHOLD-PURGE-LOCK-1 (#5438), with a static guard. | `internal/core/legal_hold.go` |
| Exports | Three paths:<br>• SIEM pull feed `GET /api/v1/audit/export` by id cursor;<br>• CSV export (audited first);<br>• access-log export, capped at 10,000 rows. | `export_audit.go`, `secret_access_log_export.go` |
| secret_access_logs | Not chained. Never deleted ("append-only, exported"). Has a BRIN index on `access_time` on PostgreSQL. | `local_purge_secret_refs.go` |

## 2. Facts from the brief, checked

| Claim | Result | How |
|---|---|---|
| ~510 B/row `audit_events`, ~210 B/row `secret_access_logs` | **Confirmed.** Growth bench g4: 13.05 GB / 25.7 M = 508 B/row and 5.43 GB / 25.9 M ≈ 210 B/row. Here, with the product's indexes, 471 B and 205 B per row (500 k rows; the synthetic rows have no `diff` column). | Growth bench report; `raw/load_plain.log` |
| ~15 MB/s, ~1.3 TB/day at 21 k reads/s | **Confirmed by arithmetic:** 21,000 × 720 B = 15.1 MB/s, and × 86,400 = 1.31 TB/day. This assumes one row in each table per read, which is what the bench shows (equal row counts). | — |
| Audit size does not reduce throughput up to 49.5 M rows | **Confirmed for the append path.** The chain head stayed at 20–36 buffers and ≤ 0.1 ms, and an insert batch at 0.165–0.174 ms, from 6.4 M to 49.5 M rows. Not true for the anomaly scans on `secret_access_logs`: 247 → 2,123 ms and 328 → 2,869 ms over the same growth. | Growth bench report (not re-run here) |
| The purge deletes a contiguous id prefix (#2639) | **Confirmed in code.** It deletes `id < B` with B as the first row at or after the cutoff; #2639 is merged. | `local_audit.go:416` |

## 3. Measurements

### Setup and limits

- **Engine:**
  - kpg is PostgreSQL 16.16 (Homebrew, arm64): `shared_buffers` 256 MB, `wal_level` minimal, `full_page_writes` **off**.
  - Data sits on a RAM disk with a warm cache. The role is not superuser, so there is no `CHECKPOINT`.
  - Every time here is therefore a **lower bound** compared with a disk-backed server.
  - Every WAL figure for `DELETE` and `VACUUM` leaves out full-page images, which production writes (see 3.2).
- **Scale:**
  - The brief asked for 20–50 M rows. That **was not possible on kpg**: its data directory is the shared 3 GB RAM disk `/Volumes/KXRAM`.
  - A 20 M-row load filled it at about 3 M rows, and the data was removed at once.
  - The runs here use **500 k rows per table**: 25 k rows per day over 20 days, product schema and indexes.
  - DELETE and VACUUM costs are linear per row (checked at 25 k, 75 k and 150 k rows).
  - Partition operations are catalog operations. Section 3.6 says which conclusions this scale cannot support.
- **Artefacts:** the scripts and raw output are outside the repository, under `PERF-RETENTION-DESIGN-1/kit` and `/raw`, each with a SHA-256 manifest.

### 3.1 Plain table: the current purge

Reproduced exactly as `DeleteAuditLogsBefore` runs it: KEYAUDIT, boundary, chained count, max id, `DELETE`, new earliest row, all in one transaction.

| Purge | Rows | Transaction time (lock held) | DELETE WAL | VACUUM time | VACUUM WAL |
|---|---|---|---|---|---|
| 1 day | 25,000 | 11.7 ms (DELETE 5.2 ms) | 1.40 MB (56 B/row) | 21.4 ms | 0.64 MB |
| 3 days | 75,000 | 31.1 ms (DELETE 13.7 ms) | 4.22 MB (56 B/row) | 36.8 ms | 1.74 MB |
| 6 days | 150,000 | DELETE alone 26.0 ms | 8.43 MB (56 B/row) | 63.6 ms | 3.38 MB |
| access log, 1 day | 25,000 | DELETE 3.9 ms | 1.40 MB | 15.4 ms | — |

Other observations:

- **Bloat:**
  - After `DELETE` + `VACUUM` the files do not shrink: `audit_events` stays at 235.5 MB.
  - Appending a fresh day afterwards reused the space: 235.5 → 235.6 MB total, heap unchanged at 176.8 MB.
  - With regular purges the table plateaus at the window size plus about one purge interval. It never shrinks without `VACUUM FULL` or pg_repack.
- **Dead index entries:**
  - Between the `DELETE` and the `VACUUM`, the earliest-row read (`ORDER BY id ASC LIMIT 1`, used for the re-anchor and the verifier start) walked dead index entries: 1,208 buffers and 1.6 ms, against 3 buffers.
  - It is not on the append path.
- **Chain head and walk on the plain table:**
  - The head reads 4 buffers in 0.02 ms (`LIMIT 17`: 5 buffers).
  - The keyset walk of 500 k rows takes 179 ms, and its `COUNT` 9 ms.

### 3.2 Extrapolation for the plain purge (unmeasured at scale)

The table uses the per-row costs measured on kpg: transaction 0.41–0.47 µs per row, `VACUUM` 0.42–0.86 µs per row, DELETE WAL 56 B per row. The DELETE-WAL column assumes each heap page touched for the first time after a checkpoint writes one 8 KB image; on these rows that is about 354 B of heap per row.

| Sustained reads/s | Rows per day per table | Audit lock held by a 1-day purge | DELETE WAL without FPI / with FPI (estimate) |
|---|---|---|---|
| 100 | 8.6 M | ≥ 3.5–4 s | 0.48 GB / ≈ 3.5 GB |
| 1,000 | 86 M | ≥ 35–40 s | 4.8 GB / ≈ 35 GB |
| 21,000 (bench ceiling) | 1.81 G | ≥ 12–14 min | 101 GB / ≈ 0.7 TB |

- These are kpg lower bounds; a disk-backed server is slower.
- While the lock is held, every audited request queues behind it. On the fail-closed paths it fails once it times out.
- **This stall, not disk space, is what rules out the plain `DELETE` above roughly 1 k reads/s.**
- Chunking (step 1) bounds the stall per transaction: 25 k rows is 11.7 ms per chunk on kpg. The WAL total and the `VACUUM` work stay the same.

### 3.3 Partitioned layouts: chain head, walk and reads

The same 500 k rows, 21 partitions: 20 full days plus one empty day ahead.

- `audit_events_i`: RANGE (id), PK (id).
- `audit_events_t`: RANGE (event_time), PK (id, event_time).
- `sal_t`: RANGE (access_time), PK (id, access_time).

Sizes against the plain table: +0.9 % for id ranges, +2.7 % for time ranges, +6.7 % for `sal_t`.

| Read | Plain | Id range | Time range |
|---|---|---|---|
| Chain head `ORDER BY id DESC LIMIT 1` | 4 buf, 0.02 ms | **4 buf, 0.04 ms** (ordered Append; only the newest partition, plus the empty one ahead, is touched) | **61 buf, 0.19 ms** (Merge Append probes all 21) |
| Link check `LIMIT 17` | 5 buf | 4 buf | 61 buf |
| Earliest row `ORDER BY id ASC LIMIT 1` | 3 buf | 3 buf | 61 buf |
| Walk batch straddling a boundary (`id > 24500 LIMIT 1000`) | 51 buf, 0.16 ms | 52 buf, 0.21 ms | 108 buf, 0.29 ms |
| SIEM feed near the head (`id > 499000 LIMIT 500`) | 27 buf, 0.08 ms | 26 buf, 0.11 ms | 67 buf, 0.13 ms |
| Full keyset walk, 500 k rows, batch 1000 | 179 ms | 273 ms | 326 ms |
| Walk `COUNT` | 9 ms | 19 ms | 21 ms |
| Audit list by time (`event_time >= day 20`, top 50) | — | 45 buf (no time pruning) | **7 buf** (pruned) |

- **Chain head:** on the id-range layout the head uses the **newest partition's primary key**, which answers the brief's question. On the time-range layout it reads every partition's primary key.
- **Anomaly scans on `sal_t`:** the 24 h horizon read 408 buffers in 3.5 ms, the same as the plain BRIN plan (534 buffers, 3.2 ms). The 30-day first-seen scan read every partition: 82 ms against 65 ms plain.
  - Partitioning only bounds that scan once retention drops below its 30-day baseline. The large win is that the table stops growing.

### 3.4 Partition count (365 partitions, 1,000 rows each)

| | Id range | Time range |
|---|---|---|
| Head, planned per query: planning / execution | 17.8 ms / 0.42 ms, 3 buf | 17.4 ms / 1.9 ms, 1,095 buf |
| Head, prepared generic plan | 0.03 ms / 0.36 ms, 3 buf | 0.03 ms / 0.73 ms, 1,095 buf |
| Relation locks taken by one head read (fast path) | 1,099 (16) | 1,099 (16) |
| Head with a pruning bound `id > 364000` | 0.15 ms planning, 3 buf | n/a |
| Full walk, 365 k rows | 1.22 s | 4.66 s |

Every unpruned read of a partitioned parent opens and locks every partition and its indexes.

- Each partition adds five relation locks (heap and four indexes). From about four partitions onward they overflow the 16 fast-path slots per backend and go through the shared lock table: about 150 locks per read at 30 partitions, about 1,800 at 365. The contention this causes was not measured (3.7).
- The appender is serialised by KEYAUDIT anyway. The costs fall on concurrent readers: audit list, SIEM feed, verifier.
- **Rule: keep 12–30 partitions**, for example monthly partitions for 365-day retention or weekly ones for 90 days. Never daily partitions over a year.

### 3.5 Partition purge

| Operation (25 k rows per partition) | Time | WAL |
|---|---|---|
| Purge transaction on `audit_events_i`: KEYAUDIT, chained count, `DETACH`, new earliest row | 5.2 ms (count 3.5 ms, `DETACH` 0.9 ms) | 8.4 KB |
| `DROP TABLE` of the detached partition (separate transaction) | 1.5 ms | 8.2 KB |
| 3 partitions in one transaction, then `DROP` | 3.1 ms + 2.3 ms | 46 KB |
| `DETACH … CONCURRENTLY` + `DROP` | 0.4 ms + 0.8 ms | 21 KB |
| Time-range audit partition, purge transaction + `DROP` | 1.5 ms + 5.6 ms | 17 KB |
| `sal_t` `DETACH` + `DROP` | 0.2 ms + 0.7 ms | 6.9 KB |

- Against the 1-day `DELETE` + `VACUUM` on the same rows (33 ms, 2.0 MB WAL without FPI), the partition drop is 5× faster (6.7 ms) and writes about 1/120 of the WAL (17 KB) even at 25 k rows.
- Its cost does not depend on rows. The `DELETE` cost is linear in rows.
- Only the chained-row `COUNT` (3.5 ms per 25 k rows) grows with the partition. It can be replaced by reading an exact count maintained at partition close (see 5.2).

**Locks (measured):**

- `DETACH PARTITION` takes ACCESS EXCLUSIVE on the parent.
- `ATTACH PARTITION` takes SHARE UPDATE EXCLUSIVE on the parent and ACCESS EXCLUSIVE on the attached table.
- `CREATE TABLE … PARTITION OF` takes ACCESS EXCLUSIVE on the parent.
- **Lock queue:** a plain `DETACH` waiting behind a 4 s reader blocked a new reader for 1.99 s, the remaining wait.
  - With `lock_timeout = '1s'`, the `DETACH` gave up after 1.00 s instead.
  - `DETACH … CONCURRENTLY` waited 1.97 s for the old reader, while a new reader ran in 1.7 ms.

### 3.6 SQLite (sqlite3 3.51, WAL mode, product indexes, 500 k rows on SSD)

| | Result |
|---|---|
| Delete 1 day (25 k rows) in one transaction | 93 ms |
| Delete in 10 k-row chunks | 55 ms each |
| Delete 3 days (75 k rows) in one transaction | 162 ms |
| Free pages after removing 125 k rows | 11,369 of 50,234 (22.6 %) |
| After appending 100 k new rows | 2,274 free; **file size unchanged** (50,234 pages) |

The SQLite writer lock already excludes appenders, so the stall is the transaction time. Chunking keeps each transaction short, and the freelist reuses the pages without `VACUUM`.

### 3.7 What is not measured

- **20–50 M rows on PostgreSQL.** Not run here because of kpg's 3 GB RAM-disk limit. The large-table constants (head, insert, anomaly scans) come from the growth bench (PG 15.20, 6.4–49.5 M rows).
  - Measuring it needs a disk-backed PostgreSQL with ≥ 80 GB free and `pg_checkpoint`.
- **WAL with full-page writes**, on a disk-backed server: the FPI figures in 3.2 are estimates.
- **`DROP` of a very large partition.** At commit, PostgreSQL unlinks one file per 1 GB segment and scans `shared_buffers` once per dropped relation. Time at 100 GB+ partitions and 32 GB+ `shared_buffers` is unmeasured.
  - This is why `DROP` runs in its own transaction, after the parent lock is released.
- **Lock-manager contention** from many partitions under concurrent readers. Only lock counts were measured.
- **The live migration** (section 6) at size. Not rehearsed; it needs a disk-backed copy of a large database.
- **`pg_dump` / `pg_restore` of a partitioned `audit_events`**, through the product's backup and restore. Not run.
- **Compressed backup size** of audit rows. The hash columns are random hex, so compression is likely about 2×, but this is unmeasured.

## 4. Options considered

| Option | Retention cost | Chain head | Cursor reads | Anchor semantics | Verdict |
|---|---|---|---|---|---|
| A. Keep one `DELETE` (today) | O(rows) under KEYAUDIT; WAL and VACUUM O(rows) | unchanged | unchanged | unchanged | Fine below ~100 reads/s. Unusable at the bench ceiling. |
| B. Chunked `DELETE`: each chunk is a full purge with its own anchor, in its own transaction | O(rows) total; stall bounded per chunk (~12 ms per 25 k rows) | unchanged | unchanged | unchanged (each chunk re-anchors) | **Step 1, both backends.** |
| C. RANGE (event_time) partitions for `audit_events` | O(1) | Merge Append over every partition | no pruning on `id >` | partition edges are not id-contiguous with today's B rule unless times are monotonic | **Rejected** for `audit_events`. |
| D. RANGE (id) partitions for `audit_events`, sized to the period | O(1) `DETACH` / `DROP` | newest partition only | prunes | strict subset of today's delete | **Step 2, PostgreSQL.** |
| E. RANGE (access_time) partitions for `secret_access_logs` | O(1) | n/a (not chained) | time-window scans prune | none | **Step 2, PostgreSQL.** |
| F. pg_partman / TimescaleDB | O(1) | as C or D | — | — | Rejected: an extension dependency for air-gapped installs. The maintenance is about 100 lines of product SQL. |
| G. Archive to cold storage, then drop | O(rows) export | — | — | — | Out of scope; already served by the SIEM feed and exports. |

## 5. Design (option D for `audit_events`, option E for `secret_access_logs`)

### 5.1 Layout

- `audit_events` is `PARTITION BY RANGE (id)`, primary key `(id)` unchanged. All four indexes stay as they are, as partitioned indexes.
- Each partition covers an id span sized from the observed append rate. A partition holds about one *retention step*: retention ÷ 12 to 30, with a floor of 1 day and a ceiling of 31 days.
- **Ids are not time.** The span is re-estimated each time a partition is created, from the rate over the last closed partition. A rate spike makes one partition larger, never wrong.
- A maintenance step keeps **at least two empty partitions ahead** of the head. It runs inside the existing scheduler under the leader lock.
- It creates each one as a standalone table, then runs `ATTACH PARTITION`. That takes SHARE UPDATE EXCLUSIVE on the parent, which does not block readers or appenders; `CREATE TABLE … PARTITION OF` would take ACCESS EXCLUSIVE.
  - Exception: when a `DEFAULT` partition exists, `ATTACH` also takes a brief ACCESS EXCLUSIVE lock on it, to check it is empty. The step therefore runs with the same `lock_timeout` and retry as the purge.
- **Safety net:** a `DEFAULT` partition receives any row above the last bound, so an append never fails for lack of a partition.
  - A row in `DEFAULT` raises an alert.
  - Maintenance stops attaching above it until an operator splits it. Attaching a range overlapping a non-empty `DEFAULT` would fail anyway.
  - With two partitions of headroom this needs a sustained rate more than twice the estimate, for longer than one partition span.
- `secret_access_logs` is `PARTITION BY RANGE (access_time)`, primary key `(id, access_time)`. Partitions are created ahead the same way, with a `DEFAULT` partition.
  - The id is still unique, because it comes from one sequence. Only the declared key widens.

### 5.2 Purge on PostgreSQL (two phases)

**Phase 1** is one transaction, the same shape as today's `PurgeAuditLogs`:

1. `refuseUnderLegalHoldInTx(ctx, tx)`, unchanged: the named lock `legalHoldLockKey`, then read the hold.
2. Take KEYAUDIT (the advisory transaction lock) and set `SET LOCAL lock_timeout`, 500 ms by default.
3. Compute boundary B exactly as today.
4. Choose the partitions whose **upper bound ≤ B**, oldest first. They lie wholly below B, so every row in them would have been deleted by today's `DELETE`.
   - Rows between the last whole partition and B stay. Retention is **up to one partition late**, never early.
5. Sum their chained-row counts. The plain `COUNT` costs 3.5 ms per 25 k rows. It can be replaced by an exact count recorded when the partition closes, signed into the partition's metadata row (an implementation choice for step 2).
6. `DETACH PARTITION` (not `CONCURRENTLY`) each chosen partition. Read the new earliest row (`ORDER BY id ASC LIMIT 1`, which hits only the first live partition: 3 buffers).
7. Persist the retention anchor (earliest row and cumulative purged count) in the same transaction, then append `system.audit_purge` as today.

- If `lock_timeout` fires, the transaction rolls back. Nothing is purged, the anchor is unchanged, and the job retries with backoff.
  - The stall seen by appenders and readers is capped at `lock_timeout`; today it is O(rows).
- `DETACH … CONCURRENTLY` is **not** used for `audit_events`. It cannot run inside a transaction, so the anchor and the removal of the rows would no longer commit atomically. In between, a verifier would see the earliest row above the anchor and report a gap.

**Phase 2** runs after commit, in its own transaction:

- `DROP TABLE` of each detached partition (named `audit_events_purged_<lo>_<hi>`).
- If phase 2 fails, a leftover table remains. It is outside the chain and outside every product query, and the next purge run drops it first.
- While a legal hold is active, phase 2 **keeps** the detached tables and reports them. The rows are already outside the chain; keeping them longer is the conservative direction.
- The same rule applies before a backup. The backup command refuses, with a clear message, while purged leftovers exist, so an archive never carries rows the anchor says are gone.

**`secret_access_logs`**: `refuseUnderLegalHoldInTx` in a short transaction, then `DETACH PARTITION … CONCURRENTLY`, then `DROP`. There is no chain and no anchor, so the concurrent form is safe here, and readers are never blocked (measured in 3.5).

### 5.3 Purge on SQLite (and PostgreSQL before step 2)

- SQLite has no partitions. The equivalent is option B: `PurgeAuditLogs` runs in chunks of at most N rows (default 10,000).
- Each chunk is a complete purge transaction, with the same legal-hold check, the same KEYAUDIT / writer lock and its own anchor update.
  - It deletes `event_time < cutoff AND id < min(B, earliest + N)`, which is still a contiguous id prefix.
- Between chunks the anchor is valid. A verifier at any instant sees a consistent anchor and earliest row.
- Pages return to the freelist and are reused (3.6), so the file plateaus.
- `auto_vacuum = INCREMENTAL` would let the file shrink, but switching an existing database needs a full `VACUUM`. It is not proposed.
- `secret_access_logs` gets the same chunked delete, without an anchor.

### 5.4 Hash chain, anchor, seals, verifier, exports

| Concern | Effect |
|---|---|
| Chain continuity | None. Ids and links are unchanged. Removing whole id-prefix partitions is a subset of today's prefix delete. The chain still starts at the anchor. |
| Chain head | Unchanged SQL. On id ranges it reads the newest partition's primary key (3.3). With ≤ 30 partitions, planning is 0.1–0.7 ms warm. An optional later change can add a lower bound (`id > cachedHead − n`) so the planner prunes to one partition. It returns the same row, with a fallback to the unbounded read if empty. Not part of this ADR. |
| Retention anchor | Same row, same signature and contents, written in the same transaction as the removal. The purged count is the sum over dropped partitions. Restart anchor: when every partition is dropped, as today. Format work in flight (DEPLOYBIND-1, #5472) does not interact; this design only changes how rows leave. |
| Seals | Unchanged. A seal names exact rows. If the rows a seal names are dropped, the seal becomes historical, exactly as after today's `DELETE`. |
| Verifier (online and offline) | Unchanged contract. The `id > last` walk prunes to the partitions involved. `COUNT(id IS NULL OR id <= last)` stays exact. Cost: walk 1.5× plain at 21 partitions (273 against 179 ms per 500 k rows), 1.2 s per 365 k rows at 365 partitions. The offline verifier's `GRANT SELECT ON audit_events` covers partitions when queried through the parent. |
| SIEM feed | Same id-cursor SQL; prunes. A cursor below the anchor behaves as after today's purge. |
| CSV / access-log export | Unchanged. Time-window reads on `secret_access_logs` prune. |
| Backup and restore | `pg_dump` dumps the partitioned parent and its partitions. Restore must create the partitions before loading, which `pg_restore` does from the dump. The restore id floor (INV-ADMIN-restore-audit-id-above-retention-anchor, #5474 in review) is unchanged: it reads `MAX(id)` through the parent. Not exercised here (3.7). |

### 5.5 Legal hold (AUDIT-OUTAGE-LEGALHOLD-1 #5373, LEGALHOLD-PURGE-LOCK-1 #5438)

Nothing new is invented. Every new removal path goes through `refuseUnderLegalHoldInTx` as its first statement:

- the scheduled audit purge;
- each SQLite chunk;
- the PostgreSQL phase 1;
- the access-log purge;
- the `DROP` of a leftover.

Placement is therefore ordered against every removal by `legalHoldLockKey`.

- Schedulers also skip through `legalHoldBlocks`, as the other retention jobs do.
- The #5438 static guard catches in-transaction `DELETE`s. It must be extended to `DETACH PARTITION` and `DROP TABLE audit_events_*` / `secret_access_logs_*`, or a future path could bypass the hold. This is part of step 2.
- #5373 lets a hold be placed during an audit outage, and the purge commits even when its own row is refused. That holds unchanged for the chunked and partition purges.

## 6. Migration

### PostgreSQL (step 2, opt-in, offline-light)

1. Run the plain chunked purge to the target retention first (step 1), so the table being converted is as small as it will get.
2. During a maintenance window, take KEYAUDIT and the leader lock (no appends), then:
   1. rename `audit_events` to `audit_events_p0`;
   2. create the partitioned `audit_events` with the same columns, defaults, sequence ownership and indexes (as partitioned indexes);
   3. add `CHECK (id >= lo AND id < hi)` on `audit_events_p0` as `NOT VALID`, then `VALIDATE`. This scans the table but takes only SHARE UPDATE EXCLUSIVE;
   4. `ATTACH` it as the first partition `[lo, hi)`, which skips the scan thanks to the validated check;
   5. create two empty partitions ahead plus `DEFAULT`, and commit.
   - The old table keeps its rows and indexes. Nothing is copied, and the downtime is catalog-only. The validation scan can run before the window.
   - `audit_events_p0` ages out as one large first partition at the end of the retention period.
3. `secret_access_logs` follows the same steps, with a time-range `CHECK` and primary key `(id, access_time)`.
   - Widening the primary key needs a new unique index on the old table, built with `CREATE UNIQUE INDEX CONCURRENTLY` before the window.
4. **Rollback:** detach every partition and `INSERT … SELECT` back into a plain table. That is an O(rows) copy, so take a backup before step 2.
5. Tables created by migrations, the restore path and the product's schema checks must learn the partitioned form. The migration is gated by a configuration switch, `storage.postgres.partition_audit: false`. Default off until a large-site rehearsal (3.7).

### SQLite

There is no layout change. Step 1 (chunked purge and scheduled retention) is the whole migration.

## 7. Retention defaults and operator controls

### Defaults (unchanged)

- Both tables are kept forever unless an operator sets a retention.
- Automatic deletion of audit evidence on upgrade would change audit semantics, which this design does not do.

### New settings

| Setting | Meaning | Default | Floor |
|---|---|---|---|
| `audit.retention.days` | Scheduled purge of `audit_events` older than N days | unset (keep) | 7 (as today). Coverage warns below 365 (NIS2 check). |
| `audit.retention.access_log_days` | Scheduled purge of `secret_access_logs` | unset (keep) | 31 (above the 30-day anomaly baseline) |
| `audit.retention.chunk_rows` | Rows per purge transaction (plain layout and SQLite) | 10,000 | 1,000 |
| `audit.retention.schedule` | When the job runs | daily 03:00 local | — |
| `storage.postgres.partition_audit` | Use the partitioned layout (step 2) | false | — |

- The scheduled job is the existing on-demand endpoint's code path on a timer. It skips under a legal hold and records each run as today.
- **Disk guard:** a warning in the health report when the database volume has less free space than 14 days of growth at the current rate. It only warns and never deletes.
- **Recommended values** in the sizing guide:
  - audit 400 days (13 months: one yearly audit cycle plus NIS2's 365);
  - access log 90 days, because every read is also an audit event and the access log is the analytics copy.

### Sizing sentence (to publish)

> Each sustained secret read per second adds about 62 MB of database per day (≈ 720 B per read: 44 MB for the audit trail, 18 MB for the access log), so plan **database disk = reads/s × (44 MB × audit retention days + 18 MB × access-log retention days) × 1.2**. Plan backup space of about three quarters of that for each full backup kept. Example: 50 reads/s with 400-day audit and 90-day access-log retention needs about 50 × (44 MB × 400 + 18 MB × 90) × 1.2 ≈ 1.15 TB of database disk.

How the numbers break down:

- 62 MB is 86,400 × 720 B: 44 MB/day from `audit_events` (510 B) and 18 MB/day from `secret_access_logs` (210 B).
- The 1.2 factor covers one purge interval of reused space, the index growth before a purge and WAL.
- The backup fraction is the heap share of a row (about 75 %). Compression is unmeasured (3.7).

## 8. Steps and ownership

1. **Step 1 (both backends):** chunked `PurgeAuditLogs`, access-log purge, scheduled retention settings, disk guard, sizing doc. This is the small change that removes the O(rows) stall.
2. **Step 2 (PostgreSQL, opt-in):** partitioned layout, maintenance job, two-phase purge, static-guard extension, migration command. Only after a disk-backed rehearsal at 20–50 M rows covers the gaps in 3.7.
3. **No change** to: the chain format, the verifier contract, the anchor format, the seals, or the legal-hold semantics.
