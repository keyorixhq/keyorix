- **INV-CORE-audit-deployment-id-read-under-seal-lock** `auditDeploymentID` is written by the
  seal adoption (`adoptAuditDeploymentID`, `loadAuditSeals`) on whatever goroutine loads the seals,
  so every other read of it in the process goes through `auditSealMu`: the restarted-chain walk and
  the purge plan read it through `boundAuditDeploymentID`, and the restart's own binding
  (`bindAuditRestartDeployment`) reads and writes it with the lock held. A read that skips the lock
  is a data race against the adoption and can sign or verify a restarted chain under a half-written
  or stale id. Why: AUDIT-RESTART-REVIEW-1 found the walk, the purge plan and the restart binding
  reading the field unlocked. Guard: `TestRestartReview_DeploymentIDReadsHoldTheLock` (a verification
  and a retention purge of a restarted chain while another goroutine writes the id) and
  `TestRestartReview_RestartBindHoldsTheLock` (the restart apply while the id is written), both in
  audit_restart_review_race_test.go. They report a missing lock through the race detector, so they
  guard only in a `-race` run (the merge-queue test-suite).
