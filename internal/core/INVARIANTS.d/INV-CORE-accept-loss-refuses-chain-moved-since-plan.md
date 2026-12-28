- **INV-CORE-accept-loss-refuses-chain-moved-since-plan** `AcceptAuditLoss`,
  `ApplyAuditRowRepair` and `RepairAuditRows` (`audit_seal_accept.go`,
  `audit_seal_repair.go`, `audit_seal_repair_plan.go`) seal only the chain their plan or
  repair record walked. Under the exclusive lock, before the in-chain event, the head the
  plan walked (accept-loss, fresh or resumed) or the repair record named must still be
  present with its hash (`auditSealPinProblem`). The re-seal (`resealAuditCheckpoint`)
  checks that head again after its walk and refuses a count below what the plan walked
  plus the in-chain event. So rows removed between the plan and the seal are refused, the
  seal stays incomplete and the trail reads broken; they are never sealed over as part of
  the accepted loss. A head that fell under the authenticated retention anchor is not a
  loss, and the count may exceed the plan's because a sanctioned retention purge appends
  its summary event (INV-CORE-audit-start-walk-survives-purge). A resumed accept-loss
  also refuses a row appended above the head its plan walked (`auditSealAppendedProblem`):
  no check of the resume plan read it, so the re-seal must not certify it; the operator
  re-runs the plan. Rows appended before the resume plan are walked by it and resume.
  Why: INFOSEC-VERIFY-1 item 1 (rows lost after the plan were sealed). Guard:
  `TestAuditSeal_AcceptLoss_ChainMovedAfterPlan_Refused`,
  `TestRepairRow_ChainMovedAfterRecord_Refused`, `TestRepairRow_PlannedRepairChainMoved_Refused`
  (their `resume` subtests drive the resumed paths), `TestAuditSeal_ResealRefusesChainBelowPin`
  (the re-seal's own pin and count floor) (`internal/core`, SQLite and PostgreSQL),
  `TestAcceptAuditLoss_PurgeOvertakingTheResealWalkStillSeals`,
  `TestAuditSeal_AcceptLossResume_AppendedAfterPlan_Refused` (SQLite and PostgreSQL). Not covered: a writer that
  removes rows and then re-chains forged rows up to a head with the planned id and hash
  needs the checkpoint key; a whole-database rollback is
  INV-CORE-audit-seal-never-valid-tamper-broken's.
