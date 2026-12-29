- **INV-AUDITVERIFY-unfinished-restart-names-resume-seal** With the checkpoint key, a trail whose
  newest authenticated seal record is a segment restart and whose verification state row is
  present, authenticates and records no discontinuity, but lacks the restart's accepted entry
  (step 4), reads BROKEN, its reason led by internal/core's `auditRestartMissingProblem` text for
  that record: "is unfinished: run admin audit restart-chain --resume-seal <digest>", or
  "completed at audit event #N" when a completion event names the record. Never RESTARTED. A
  missing, garbled or discontinued row keeps its own reason (narrower than the online walk, #6098).
  Why: docs/adr-134-audit-segment-restart.md §4.4, #6169. Guard:
  `TestRestartUnfinished_OfflineNamesResumeSeal` (internal/core), `scripts/drills/restart-chain.sh`
  step 5. Not covered: a deployment that never saved a state row reads RESTARTED offline (pinned in
  the same test).
