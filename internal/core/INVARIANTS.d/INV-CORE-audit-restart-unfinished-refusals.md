- **INV-CORE-audit-restart-unfinished-refusals** While a segment restart is unfinished
  (`AuditSegmentRestartUnfinished`), an audit purge and a checkpoint key change (rotate-kek,
  migrate-provider) refuse before they write anything, with `ErrAuditRestartUnfinished` naming
  `admin audit restart-chain --resume-seal <digest>`; after `--resume-seal` they run. Every core
  function that removes or rewrites audit rows through storage, or builds a key transition record,
  calls `refuseWhileAuditRestartUnfinished` first or is a registered exemption with a reason; outside
  core no code removes audit rows itself, and every KEK change runs core's
  `PrepareAuditKeyTransition` through `prepareWith` before a key file is written. Why: ADR-134
  §10.1 rule 6, §10.2 rows 19-20, §11 session 4 (RESTART-UNFINISHED-GUARD-1). Guard:
  `audit_restart_unfinished_refusal_test.go` (`TestRestart_PurgeWhileUnfinished_Refused`,
  `TestRestart_ChainReencodeWhileUnfinished_RefusedByPreflight`),
  `audit_restart_unfinished_keychange_test.go` (`TestRestart_KeyTransitionWhileUnfinished_Refused`),
  `server/admin/restart_unfinished_refusal_test.go` and `restart_unfinished_keychange_test.go`
  (SQLite and PostgreSQL), static `guards/audit_restart_unfinished_guard_test.go`
  (`TestAuditRestartUnfinished_CoreSinksRefuseFirst`,
  `TestAuditRestartUnfinished_NoAuditRowRemovalOutsideCore`,
  `TestAuditRestartUnfinished_KEKChangesRunTheAuditPrepare`).
