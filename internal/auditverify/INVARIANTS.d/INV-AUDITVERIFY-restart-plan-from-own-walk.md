- **INV-AUDITVERIFY-restart-plan-from-own-walk** `PlanRestart` (`restart_plan.go`) plans a
  segment restart only from its own walk under the checkpoint key. It plans only a BROKEN chain
  whose first break is at a row of the current segment and equals the operator's expected id. It
  refuses, naming the reason, a VALID, SEALED, REPAIRED, RESTARTED or INDETERMINATE chain, the
  legacy encoding, an untrusted seal record, rows below the signed retention anchor, a break in a
  closed segment, a break list made only of lost rows (accept-loss), and a row written by a newer
  binary. The closed segment it commits to (from, tail, rows, rows digest, breaks) comes from the
  verifier's own break enumeration, and the plan digest covers the closed segment and the rollback
  check, so a change to any row of the segment, an unhashed column included, changes the digest.
  A record built from the plan and written with its genesis row reads RESTARTED. Why:
  docs/adr-134-audit-segment-restart.md §4.2-4.3, F6, F12 (#4824). Guard:
  `TestPlanRestart_ModifiedRow_PlanCommitsAndRestarts`, `TestPlanRestart_BreakInCurrentSegment_FromGenesis`,
  `TestPlanRestart_DigestCoversEveryRow`, `TestPlanRestart_Refusals`,
  `TestPlanRestart_StoreWritesRestart_Restarted` (restart_plan_test.go, SQLite and PostgreSQL).
