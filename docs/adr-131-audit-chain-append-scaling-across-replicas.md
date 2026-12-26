# ADR-131: Audit chain appends that scale with replicas

**Status:** Proposed (2026-12-11, PERF-AUDIT-SEQ-DESIGN-1). A design record only: no product code
changes with it. Each implementation step in "Decision" needs its own PR, invariant and red proof.
**Implementation state (main, 2026-12-25):** the single-statement head read and link is built for
the in-transaction (direct) append, `internal/storage/store/local_audit_chain_direct_postgres.go`
(PERF-AUDIT-LOCK-1), with the two-replica test
`TestDirectAppend_PostgresReplicasStayChainedInCommitOrder`. Decision step 1 for the audit
flusher is not built: the flusher still uses the one-flight head cache
(`internal/storage/store/local_audit_chain_one_flight.go`, `INV-STORE-audit-one-flight-commit`).
Step 2, option (5), is not built. The mixed-version statements below predate the schema-epoch
floor 15 and are no longer true; see "Consequences".
**Date:** 2026-12-11
**Origin:** finding F2 of the HA performance sessions (PERF-HA-BASELINE-1, PERF-HA-CLOUD-1,
PERF-HA-GROWTH-1): audited throughput falls as replicas are added.
**Related:** ADR-029 (hash-chained audit events), ADR-112 Amendment 3 (`audit_durability`),
ADR-115 (local audit journal), ADR-116 (signed checkpoints), ADR-127 (published anchors),
ADR-129 (audit witness), `docs/specs/fast-audit-mode.md`, `docs/specs/audit-pipelined-commits.md`,
PR #5448 (PERF-AUDIT-LOCK-1, in-transaction append computes the hash in SQL).

## Context

### What F2 is

ADR-029 serialises every append with `pg_advisory_xact_lock(KEYAUDIT)`. The lock is
transaction-scoped, so it is held from the lock statement through COMMIT. Under it the appender
reads the chain head, hashes the batch, inserts and commits. Replicas share one lock, so the chain
is one serial queue for the whole cluster. The measured symptom:

| Source | Setting | 1 replica | 2 replicas | 3 replicas |
|---|---|---|---|---|
| PERF-HA-CLOUD-1 | cloud NVMe, audited reads, c=10 | 9,294 req/s | 6,700 (−28 %) | 4,997 (−46 %) |
| PERF-HA-CLOUD-1 | mean KEYAUDIT waiters | 0.02 | 0.49 | 1.18 |
| PERF-HA-BASELINE-1 | pve01, `strict`, c=10 | 1,282 req/s | 754 (−41 %) | 556 (−57 %) |
| PERF-HA-BASELINE-1 | pve01, `standard`, c=10 | 1,730 req/s | 1,320 (−24 %) | 1,112 (−36 %) |

Neither host was saturated (busiest host 47 % CPU, PostgreSQL 46 %, steal ≤ 0.26 %): the loss is
waiting, not work. In the cloud run the critical section was about 0.6 ms, of which the WAL fsync
was 0.08 ms (14 %). The rest was statements and LAN round trips made while holding the lock.

### Why more replicas make it slower, not just flat (re-checked on origin/main f164d07b7)

- **The one-flight cache does not survive turns.** The flusher sends a batch in one flight only
  while `auditChainHeadCache` is armed (`INV-STORE-audit-one-flight-commit`). It arms after `need`
  consecutive two-flight batches found the flusher's own last row as the head, and each miss
  doubles `need` up to 64. With two or more replicas taking turns, the head is almost never this
  replica's own row, so every batch takes two flights: lock + read head, then hash in Go, then
  INSERT + check + COMMIT. That is one extra round trip under the lock, paid by every replica.
- **Batches cannot merge across replicas.** One replica at c=50 reaches about 17 events per
  commit. With three replicas the same load arrives as three streams of smaller batches, and each
  batch pays the full critical section.
- **`strict` serialises the fsync.** A `strict` commit is durable inside the lock, so the WAL
  fsyncs of different replicas cannot be group-committed: the next appender cannot start until
  the previous fsync returns.
- **Pipelining is single-writer only.** Pipelined batches (`INV-STORE-audit-pipelined-batches`)
  arm only with `single_writer`. They do not apply to a cluster.

The secret-mutation transaction (F1: durable commit while holding KEYAUDIT; writes are flat at
about 290/s on SSD) is the same pattern, but it is out of scope here except where noted. PR #5448
shortens its in-lock section.

### Constraints any option must keep

1. **Tamper evidence (ADR-029).** One hash chain in `id` order. `entry_hash` is computed over the
   unchanged canonical encoding. Every row is linked and re-hashed by `VerifyAuditChain`
   (`INV-STORE-audit-walk-every-row`).
2. **Fail closed.** A request that needs an audit row does not succeed before its row is
   committed. Under `strict`, it does not succeed before the row is durable (ADR-112 Amendment 3).
3. **Verifier compatibility.** `VerifyAuditChain`, `admin verify-audit`, offline
   `verify-audit --anchor`, exports, signed checkpoints (ADR-116) and published anchors (ADR-127)
   accept the chain without a format version change.
4. **Mixed-version safety.** A rolling upgrade has old and new replicas appending at the same
   time.
5. **No new trust.** No new network listener between replicas, no new secret, and no weaker
   security default.

## Options

A list of options is not a list of designs to build. (4a) and (4b) are two ways to remove the
extra round trip; (5) removes the fsync from the critical section; (1)–(3) restructure who
appends.

### (1) A per-cluster sequencer replica

One replica holds a lease (a session advisory lock or a lease row with an expiry) and is the only
appender. The other replicas send their events to it and wait for its commit before answering.

- **Invariants:** chain format unchanged. One appender means large batches across the whole
  cluster. Fail-closed holds only if followers wait for the leader's commit acknowledgement, which
  adds a network hop to every audited request.
- **Leader crash:** in-flight events are lost. Their requests fail (fail closed), and followers
  retry against the new leader after the lease expires. The availability gap equals the lease
  timeout. Audited requests stall cluster-wide for that long.
- **Split brain:** two leaders both take KEYAUDIT, so the chain stays correct. Only throughput
  suffers. A session advisory lock as the lease needs a direct (non-pooled) connection
  (`INV-STORE-advisory-lock-pooler-scope`).
- **Replica added/removed:** discovery via the lease row. Removing the leader is a planned
  failover.
- **Restore:** unchanged (the chain is in the database).
- **Verifier, exports, seals:** unchanged.
- **Upgrade:** old replicas append directly under KEYAUDIT next to the leader, which is correct
  but forfeits the gain until every replica is upgraded.
- **Cost:** a new authenticated inter-replica channel (mTLS listener, peer identity, back-pressure)
  is new attack surface and a new failure domain. Constraint 5 is broken.
- **Gain:** bounded by (2), which batches across replicas the same way without the channel.
  **Not measured** (no prototype; the network channel is the expensive part to build).

### (2) Group commit through PostgreSQL: an ingest table plus one linker

Appenders INSERT their events, unlinked, into an ingest table. That is an ordinary short
transaction, with no KEYAUDIT. One linker (any replica holding a lease) moves rows in arrival
order into `audit_events` under KEYAUDIT with `DELETE … RETURNING`, hashes them and commits. It
then wakes the waiting appenders (LISTEN/NOTIFY per process with the linked sequence numbers).

- **Invariants:** chain format unchanged. Fail-closed requires the appender to wait for the
  link, not for the ingest insert. A row in the ingest table is not an audit record.
- **Linker crash:** unlinked rows stay in the ingest table and the next lease holder links them.
  Waiting requests time out and fail (fail closed). Their events may still be linked later, so the
  audit log may record an action whose request failed. That over-reports, which is the safe
  direction, but it is new.
- **Split brain:** two linkers serialise on KEYAUDIT. The chain stays correct.
- **Replica added/removed:** nothing to do. **Restore:** the ingest table is restored with the
  database, and its rows are linked on start (their requests already failed).
- **Verifier, exports, seals:** unchanged (the ingest table is not part of the chain).
- **Upgrade:** a new table (migration). Old replicas keep appending directly, which is correct.
- **Gain:** the prototype ("(2)" in the tables) shows a latency penalty of three hops instead of
  one. It wins only when the lock, not latency, is the limit (see Measurements).

### (3) Several independent chains plus merge/anchor records

Each replica appends to its own chain (`chain_id`, its own lock key). A periodic anchor record
commits to the heads of all chains.

- **Invariants:** tamper evidence per chain. The total order of events across replicas is lost:
  between two anchors only a partial order exists. That matters to an auditor reconstructing a
  sequence across replicas.
- **Verifier:** **breaks compatibility.** Rows interleave by `id` across chains, so today's
  verifier sees broken `prev_hash` links. The verifier, exports, signed checkpoints (a vector of
  heads), ADR-127 anchor files and `verify-audit --anchor` all need a versioned format.
- **Replica added/removed:** open a chain (genesis anchored in the next merge record) or close one
  (final record). A replica that disappears without closing leaves a chain the verifier must
  accept as "open". Retention (`INV-STORE-retention-anchor-never-downgraded`) becomes per chain.
- **Restore, split brain:** per chain as today. Two processes with the same `chain_id` are
  serialised by that chain's lock.
- **Upgrade:** a one-way format change. It needs a cut-over record and every verifier upgraded
  first.
- **Gain:** the ceiling. There is no shared lock on the hot path.

### (4a) Keep one chain and make the head cache survive turns

Teach the flusher the head another replica wrote, so its batch can still go in one flight:
either NOTIFY each commit's last (id, entry_hash), or try optimistically with a cached head and
fall back to two flights on a miss.

- A broadcast head is stale by the time it arrives. Under real contention the next appender is
  usually racing the notification, so the in-lock head check misses. Each miss costs today's
  two-flight retry plus a doubled `need`. An optimistic attempt cannot do better than "the head is
  known exactly when the lock is granted".
- **Its upper bound is (4b)**, which learns the head inside the locked statement and never misses.
  (4a) is therefore not prototyped separately; (4b) is the measured ceiling of any
  cache-survival scheme.

### (4b) One flight always: link inside the INSERT statement

Send the batch's canonical fields without `prev_hash`/`entry_hash`. The INSERT reads the head
under the lock in a recursive CTE and computes each `entry_hash` in SQL as
`sha256(len ‖ prev ‖ tail)`, where `tail` is the Go-encoded canonical bytes after the prev field.
That is the construction #5448 already uses for the in-transaction append (`auditEntryHashTail`).
Go re-derives every returned hash after commit and fails closed on a mismatch. The lock remains a
separate statement before the INSERT, so the INSERT's snapshot post-dates the lock grant (the
READ COMMITTED rule #5448 documents).

- **Invariants:** chain format unchanged (the bench checks that the SQL hash equals
  `ComputeAuditEntryHash` byte for byte). One round trip per batch under the lock for any number
  of replicas, and no cache, so no arming or miss rules.
- **Failure modes:** the same as today. The statement either commits a linked batch or nothing.
  Leader crash and split brain do not apply.
- **Verifier, exports, seals:** unchanged.
- **Upgrade:** rolling. Old two-flight replicas and new one-flight replicas interleave correctly,
  because both take KEYAUDIT and both read the head under it. *(Superseded: since floor 15, for
  audit hash version 3, no older binary may run against the schema and the upgrade is scale to
  zero; see "Consequences".)*
- **Gain:** see Measurements. It removes the per-batch extra round trip that F2 adds with turns.

### (5) `strict` durability outside the lock (with 4b)

Commit the audit transaction with `SET LOCAL synchronous_commit = off` under KEYAUDIT, as
`standard` does today. Then, before answering the request, wait until the WAL is flushed past
that commit. The wait is a durable barrier transaction (assign an xid and commit with
`synchronous_commit = on`, whose commit record follows ours). It is pipelined in the same flight,
right after the audit COMMIT, so it adds no round trip. PostgreSQL's group commit then shares one
fsync among all replicas waiting at that moment, instead of one fsync per lock turn. If the audit
transaction fails, the pipeline skips the barrier, and the batch is failed as today.

- **Why the chain stays sound after a crash:** WAL is replayed in LSN order and is never
  replayed past a gap. A batch linked onto another batch's head has a later commit LSN. A crash
  therefore loses a suffix of the chain, never a middle. No request was answered for a row in that
  suffix, because answering waits for the flush, so fail-closed holds.
- **What changes:** a `strict` row becomes visible to other sessions before it is durable (today
  only `standard` rows are). Two readers care:
  - The next appender chains onto it. That is safe by the suffix argument.
  - The checkpoint/anchor path must not sign or publish a head that is not yet durable. The
    checkpoint transaction commits durably and its commit record follows the head it read, so its
    commit flushes the head. ADR-127 publishes after that commit. The implementation must add an
    invariant and a test that publication (and any export or seal of a head) happens only after
    a durable commit that follows the head. `standard` already has this exposure today, so the
    same check closes it there.
- **Restore, replicas:** unchanged.
- **Verifier:** unchanged.
- **Upgrade:** rolling. An old replica committing durably under the lock is still correct next
  to a new one.
- **Secret mutations (F1)** could use the same pattern, but that would make a mutated secret
  visible before it is durable. That is a semantic change and needs its own decision; it is not
  proposed here.
- **Gain:** see Measurements (emulated fsync).

## Measurements

**Setup.** MacBook laptop, kpg PostgreSQL 16.16 (local, `fsync=off`, so fsync and round trips are
**emulated**). A multi-process harness (not committed: the repository has no in-tree benchmark
convention) runs `r` OS processes, each a "replica" with 10 concurrent audited appenders.

- Round trips: each client write is delayed by 250 µs, measured at about 285 µs per write,
  roughly a same-zone LAN.
- `strict` fsync: a deferred constraint trigger that busy-waits 1 ms once per durable
  transaction, inside the lock.
- Option (5) flush outside the lock: a shared device model, serialised by its own advisory lock,
  that covers every commit linked before the flush began. That is PostgreSQL group commit in
  shape.
- "current" is the unchanged production `LocalStorage.LogAuditEvent` flusher.
- Every run ends with the unchanged `VerifyAuditChain` over the whole chain (`valid` in every
  cell) and a check that rows = acknowledged events.
- Each cell is the median of 3 interleaved repetitions of 15 s after 3 s warm-up.
- The laptop was shared with other work. Its 1-minute load average was 3.3–34 during matrix 1
  (2026-12-11 17:34–18:05 UTC) and 3.2–12.1 during matrix 2 (18:06–18:18 UTC). Single cells vary
  up to 3× in matrix 1, so read the medians and the same-run comparisons, not single numbers.
- Lock waiters is the mean number of sessions waiting for KEYAUDIT in `pg_locks`, sampled every
  5 ms.

**Table A: `standard` (matrix 1), 250 µs round trip. Audited events/s (lock waiters).**

| Option | 1 replica | 2 replicas | 3 replicas | Loss at 3 vs 1 |
|---|---|---|---|---|
| current code | 8,587 (0.00) | 5,296 (0.46) | 2,755 (1.41) | −68 % |
| (4b) link in SQL, one flight | 10,041 (0.00) | 9,886 (0.06) | 9,200 (0.15) | −8 % |
| (2) ingest table + linker | 4,219 (0.00) | 3,671 (0.00) | 3,758 (0.00) | −11 % |
| (3) one chain per replica | 9,908 (0.00) | 9,763 (0.00) | 9,330 (0.00) | −6 % |

The current code reproduces F2's shape (cloud: −28 % / −46 %, waiters 0.49 / 1.18). (4b)
matches (3), the no-shared-lock ceiling, within noise. Both sit at about 10,000 events/s whatever
the replica count, which is this laptop's harness ceiling. Any headroom (3) has above (4b) is
therefore **not visible** here. (2) is the slowest in every cell: an event makes three hops
(ingest insert, link, notify) instead of one.

**Table B: `strict`, 250 µs round trip, 1 ms fsync. Matrix 2 (quieter); matrix 1 in brackets.**

| Option | 1 replica | 2 replicas | 3 replicas | Waiters at 3 |
|---|---|---|---|---|
| current code | 3,328 [3,281] | 1,676 [1,271] | 1,132 [1,007] | 1.63 |
| (4b) | 3,338 [3,284] | 2,327 [1,943] | 1,519 [1,408] | 1.60 |
| (4b)+(5), barrier as a second round trip | 2,385 [2,726] | 2,601 [2,558] | 2,420 [2,267] | 0.20 |
| (4b)+(5), barrier pipelined after COMMIT | 3,303 | 2,423 | 2,413 | 0.09 |
| (2) ingest + linker (matrix 1 only) | [2,371] | [2,099] | [2,358] | 0.00 |

Under `strict` the fsync inside the lock dominates. (4b) alone recovers 18 % of the 3-replica
loss (1,132 → 1,519 of the 3,328 single-replica rate). (5) with the barrier pipelined in the same
flight recovers 58 % (→ 2,413, ×2.1) and costs nothing at one replica. With the barrier as a
separate round trip, (5) costs 17–28 % at one replica, so the pipelined form is the one to build.
Above one replica (5) is flat: the emulated device then flushes about 2.4k events/s in shared
fsyncs. How real PostgreSQL group commit behaves there is **not measured** (see below).

**Table C: control, no added round trip (`standard`, matrix 1).** Current 36,418 / 12,849 /
7,103 events/s, against (4b) 47,472 / 26,941 / 17,869. These cells are the noisiest: single runs
range up to ten times apart. They show the same direction even when the only per-batch cost
under the lock is PostgreSQL itself.

**How much of the loss (4) recovers** (the question the brief asks for (4)):

- `standard`: all of it in this setup. (4b) at 3 replicas is within 8 % of its own 1-replica rate
  and above the current code's 1-replica rate.
- `strict`: 18 %. The rest needs (5).

Every number is a medians-of-three, emulated-latency figure from one laptop.

| Option | Tamper evidence | Fail closed | Verifier / exports / seals | Rolling upgrade | New parts | Measured gain at 3 replicas |
|---|---|---|---|---|---|---|
| (1) sequencer replica | kept | kept if followers wait for the leader | unchanged | yes, gain only when all upgraded | lease, inter-replica mTLS channel | not measured; bounded by (2) |
| (2) ingest table + linker | kept | kept if appenders wait for the link | unchanged | yes (new table) | table, lease, NOTIFY | `standard` 3,758 vs 2,755; slowest option in every cell |
| (3) chain per replica | per chain; no total order | kept | **format change** | no, one-way cut-over | chain_id, merge records, verifier v2 | `standard` 9,330 (= (4b) here) |
| (4a) cache survives turns | kept | kept | unchanged | yes | head broadcast | not built; bounded by (4b) |
| (4b) link in SQL | kept | kept (Go re-verifies) | unchanged | yes | none (reuses #5448's encoding) | `standard` 9,200 (×3.3); `strict` 1,519 (×1.3) |
| (4b)+(5) durable outside the lock | kept; crash loses a suffix, never acknowledged | kept (ack after flush) | unchanged; publication must follow a durable commit | yes | barrier statement | `strict` 2,413 (×2.1) |

## Decision (proposed)

1. **Adopt (4b) for the Postgres audit flusher.** Every batch goes in one flight:
   - the lock statement;
   - then one INSERT that reads the head under the lock and computes the hashes in SQL from the
     Go-encoded tail (the construction and SQL hash prefix of #5448);
   - then COMMIT.

   Go re-derives every stored hash and fails closed on a mismatch. This replaces the one-flight
   cache (arming, `need` doubling, the two-flight retry) on pgx pools. Its invariant replaces
   `INV-STORE-audit-one-flight-commit`. SQLite and non-pgx pools keep today's path. Pipelined
   batches (`single_writer`) are re-based on the same statement in that PR. The work starts after
   #5448 merges, because it shares that code.
2. **Adopt (5) for `audit_durability: strict`, after step 1, in its own PR.** The audit
   transaction commits with `synchronous_commit = off` under KEYAUDIT. A durable barrier is
   pipelined after COMMIT in the same flight, and requests are answered only after it returns.
   Before that PR merges:
   - an invariant and a test that a signed checkpoint, a published anchor (ADR-127), an export
     seal and the ADR-129 witness only take a head that a durable commit follows;
   - a crash test (kill PostgreSQL in the e2e VM under load) that shows only an unacknowledged
     suffix is lost and that `VerifyAuditChain` stays valid;
   - a measurement on real disks (pve01 or cloud) that confirms the gain.
3. **Do not adopt (2), (1), (3) or (4a) now.**
   - (2) was the slowest in every measured cell.
   - (1) can at best match (2) and needs a new authenticated channel between replicas.
   - (3) changes the verifier contract, and its gain over (4b) was not visible in this setup.
   - (4a) is dominated by (4b).

   Revisit (3) only if a real-host measurement after steps 1 and 2 shows KEYAUDIT as the limit
   again.
4. **Out of scope:** the secret-mutation transaction (F1) keeps its durable commit under the lock.
   Applying (5) there would make a mutated secret visible before it is durable, which is a
   semantic change that needs its own decision.

## What is not measured

- **Real round trips and real fsync.** kpg has `fsync=off`. Round trips (250 µs per write) and the
  fsync (1 ms busy-wait) are emulated. No cloud host, no pve01 and no network was used.
- **Real PostgreSQL group commit for the barrier in (5).** The barrier is modelled by a function
  that serialises flushes and covers every earlier commit. The real `txid_current()` durable
  transaction, `commit_delay` and the plateau at about 2.4k events/s are not measured.
- **(1) the sequencer** was not built. (2) stands in for its batching only.
- **(4a)** was not built; it is bounded by (4b) by construction.
- **The headroom of (3) above (4b).** Both hit the same harness ceiling of about 10k events/s.
- **Larger loads and clusters:** only c=10 per replica and 1–3 replicas were measured. Not
  measured: c=50, more replicas, and batches above a few events.
- **End-to-end requests.** The harness measures the audit append path only: no HTTP, no
  secret-read transactions (F3), no connection budget (F4), and not the mutation path (F1).
- **The interaction with #5448's in-transaction append** under mixed load.
- **The checkpoint/anchor ordering under (5)** is argued above, not tested.
- **Machine noise.** The laptop was shared (load up to 34). Medians of three are reported and the
  spread is in the data file.

## Consequences

- With (4b), audited `standard` throughput stops falling with replicas in the emulation (−8 % at
  3 replicas instead of −68 %), and KEYAUDIT waiters drop from 1.41 to 0.15. The flusher loses
  its cache logic, and with it one class of retry paths.
- With (5), `strict` keeps its guarantee for the client (no answer before the row is durable) but
  no longer serialises fsyncs across replicas. A durable-but-not-yet-visible window becomes a
  visible-but-not-yet-durable window for audit rows. That is what `standard` already has, and the
  publication invariant in step 2 covers it.
- No change to the chain format, the verifier, exports, checkpoints, anchors or retention. Mixed
  old and new replicas stay correct during a rolling upgrade. *(No longer true, for reasons
  outside this ADR: audit hash version 3 raised the schema-epoch floor to 15 and the segment
  restart raised it to 16. Old replicas must be stopped before the first new one starts; the
  reasons are in the comments above `minCompatibleSchemaEpoch`,
  `internal/storage/factory_schema_epoch.go`, and in
  `docs/upgrading.d/audit-hash-version-3.md`.)*
- The remaining serial work per batch is one round trip plus the SQL hashing under the lock. That
  is the next ceiling if cluster audit load grows beyond what these numbers show.
