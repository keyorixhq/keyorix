- **INV-CORE-audit-restart-unfinished-reads-broken** A segment restart whose §4.4 step 4 has
  not run reads `broken` online, naming `admin audit restart-chain --resume-seal <digest>`, never
  `restarted` or `valid` (`auditRestartUnfinishedProblem`, `auditVerifyStateSealProblem`). Done
  means the authentic verification state holds the accepted entry of kind `restart` naming the
  newest record's digest, which only step 4 writes; a seal count is not enough, because a server
  that saves the state while the restart is unfinished covers every seal. `ApplyAuditSegmentRestart`
  writes only a record signed under the current checkpoint key, of this deployment, built on the
  current audit head, and refuses while a restart is unfinished and its segment walks cleanly;
  `ResumeAuditSegmentRestart` completes only the unfinished restart with that digest and refuses one
  whose new segment is broken, and one whose walk holds fewer events or an earlier head than the
  high-water mark or a checkpoint authenticating under the current seal list certifies
  (`auditRestartResumeFloorProblem`, #6098: a resume never certifies a truncated tail). Why:
  ADR-134 §4.4, §10.2 rows 12-17 (#4824), #6098. Guard:
  `audit_seal_restart_apply_test.go` (`TestRestartChain_CrashAtEachStep_ReadsBrokenThenResumes`,
  `TestRestartChain_ServerStateSaveWhileUnfinished_StaysUnfinished`,
  `TestRestartChain_ServerAppendsWhileUnfinished_ResumeCompletes`,
  `TestRestartChain_UnfinishedWithBrokenNewSegment_RestartAllowed`, `TestRestartChain_ApplyRefusals`),
  `audit_restart_resume_state_test.go` (`TestRestartResume_TruncatedTail_Refused`).
