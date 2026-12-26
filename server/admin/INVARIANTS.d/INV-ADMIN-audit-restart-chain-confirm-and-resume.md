- **INV-ADMIN-audit-restart-chain-confirm-and-resume** `admin audit restart-chain`
  (`audit_restart_chain.go`) writes a segment restart only with `--confirm --plan <digest>` where the
  digest is the one the plan run printed for the chain as it is now; the plan run, a stale digest and
  a wrong `--expect-first-broken-id` write nothing. It requires the recovery key on stdin, two
  different typed names and the expected first broken id, and without the SQLite witness it requires
  `--no-anchor-dir-acknowledged`. The write goes through the core (`ApplyAuditSegmentRestart`,
  ADR-134 §4.4 steps 1-4); an anchor publication failure is a WARNING and the restart stands. While a
  restart is unfinished a new one is refused unless the unfinished one's segment walks broken;
  `--resume-seal <digest>` completes only the unfinished restart with that digest. No online route
  names the planner, the store writer or the core's write and resume. Why:
  docs/adr-134-audit-segment-restart.md §4.2-4.4, §10.2 (#4824). Guard:
  `TestRestartChain_Confirm_ModifiedRowNoOriginal_Restarted`, `TestRestartChain_UnfinishedThenResume`,
  `TestRestartChain_AnchorPublicationFails_WarnsAndStands`, `TestRestartChain_ResumeSealFlags`,
  `TestRestartChain_PlanPrinted_NothingWritten`, `TestRestartChain_ConfirmWithStalePlanDigest_Refused`,
  `TestRestartChain_ExpectFirstBrokenIDMismatch_Refused`, `TestRestartChain_RequiresRecoveryKeyAndTwoNames`,
  `TestRestartChain_RecoveryKey_MustMatch`, `TestRestartChain_Command_ForceRefused`,
  `TestRestartChain_Command_StorageRefused`, `TestRestartChain_WitnessPresent_RollbackCheckWitness`,
  `TestRestartChain_NoOnlineRoute` (SQLite).
