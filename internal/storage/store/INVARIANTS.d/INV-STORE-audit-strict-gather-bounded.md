- **INV-STORE-audit-strict-gather-bounded** Under strict audit durability on Postgres the batching
  flusher may hold a batch open to let the callers its last commit released join it, but only
  within strict bounds. A lone caller, the first batch of a run and a batch after a pause never
  wait (target reached, or no deadline). No batch waits past `auditStrictGatherMax` after the
  release, nor longer than three quarters of the smoothed commit cycle. A smoothed cycle shorter
  than `auditStrictGatherMinCycle` (fast storage) opens no window, and one slow cycle does not
  open one either. The target counts only the batches whose callers can still be out (the last
  one, or the last `auditPipelineDepth` when pipelined), so the flusher never waits for a caller
  it already counted. A wait that runs to its deadline turns waiting off for the next
  `auditStrictGatherBackoff` cycles. Nothing waits while a pipelined batch is in flight. The batch
  is formed in queue order and committed exactly as before, so chain order is commit order, a
  commit failure still fails every item closed, and each caller still returns only after its rows
  are durable. Standard durability, SQLite and a store with a linger window never wait. Why:
  closed-loop strict callers split into two groups that took turns on the fsync (1 and 9 events
  per commit at c=10), halving events per fsync on slow disks (PERF-AUDIT-STRICT-BATCH-1). Guard:
  `local_audit_strict_gather_test.go` (`TestAuditStrictGather_LoneCallerDoesNotWait` with an
  hour-long window, so a wrong wait hangs; `_NoWaitAfterDeadline`, `_FastCommitsNeverWait`,
  `_OneSlowCycleOpensNoWindow`, `_WaitIsBounded`, `_WindowNotLongerThanCommitCycle`,
  `_TargetCountsOnlyOutstandingBatches`, `_MissedWaitBacksOff`, `_SQLiteNeverGathers`,
  `_PostgresStrictOnly`; `_FlusherJoinsReleasedCallers_Postgres`: through the real flusher,
  commits carry every released caller and the chain verifies).
