- **INV-ADMIN-audit-restart-chain-plans-only** `admin audit restart-chain`
  (`audit_restart_chain.go`) writes nothing in this release: it prints the plan and its digest,
  refuses `--confirm` without `--plan`, refuses a digest the chain no longer matches, and refuses the
  matching digest too, until the server's walk can certify past a v 3 seal record (ADR-134
  FORMAT-2). It requires the recovery key on stdin, two different typed names and the expected first
  broken id, and without the SQLite witness it requires `--no-anchor-dir-acknowledged`. No online
  route names the planner or the store writer. Why: docs/adr-134-audit-segment-restart.md §4.2-4.4
  (#4824). Guard: `TestRestartChain_PlanPrinted_NothingWritten`,
  `TestRestartChain_ConfirmWithStalePlanDigest_Refused`, `TestRestartChain_ExpectFirstBrokenIDMismatch_Refused`,
  `TestRestartChain_RequiresRecoveryKeyAndTwoNames`, `TestRestartChain_RecoveryKey_MustMatch`,
  `TestRestartChain_Command_ForceRefused`, `TestRestartChain_Command_StorageRefused`,
  `TestRestartChain_WitnessPresent_RollbackCheckWitness`, `TestRestartChain_NoOnlineRoute` (SQLite).
