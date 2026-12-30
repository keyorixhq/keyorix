- **INV-CORE-audit-restart-completed-put-back-not-unfinished** A segment restart that completed
  appends one in-chain `system.audit_chain_restart_completed` event after §4.4 step 4 saved the
  verification state, naming the record digest and how it completed (`--confirm`, or resumed
  with `--resume-seal <digest>`); a run that stops part way appends none. When the state later
  lacks the restart's accepted entry and such an event names its digest, the verdict says the
  restart completed and an older state was put back, never "is unfinished"; it still reads
  `broken` and names `--resume-seal <digest>` (`auditRestartMissingProblem`, used by
  `auditRestartUnfinishedProblem` and `auditVerifyStateSealProblem`). The event only changes the
  diagnosis, never the verdict. A state row that was removed (an in-chain marker, discontinuity
  or completion event, or this process's read, shows it existed), does not authenticate or
  carries a discontinuity is a discontinuity, not a restart to resume: nothing reads unfinished,
  neither verifier names `--resume-seal`, and `ResumeAuditSegmentRestart` refuses
  (`auditRestartStateJudged`, offline `checkVerifyState`; #6098). Why: RESTART-CHAIN-LOWS-1
  (PR #6024 LOW findings), ADR-134 §4.4, #6098.
  Guard: `audit_seal_restart_lows_test.go` (`TestRestartChain_Completion_Recorded`,
  `TestRestartChain_CompletedThenPutBack_NotUnfinished`), `audit_restart_resume_state_test.go`
  (`TestRestartResume_StateDiscontinuity_NotUnfinished`), and
  `server/admin/audit_restart_chain_lows_test.go` (`TestRestartChain_Resume_Recorded`,
  `TestRestartChain_CompletedThenPutBack_NotUnfinished`) on SQLite and PostgreSQL.
