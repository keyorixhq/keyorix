### Fixed
- **Removing a project member also records a break-glass grant made during the removal.**
  A break-glass activation for the member that committed while the removal was running
  could be deleted without a `role.removed` audit row. The activation now takes the
  member's row lock first, the lock the removal holds while it lists and deletes the
  member's grants, so the activation either waits for the removal and survives it or is
  listed and recorded as removed. Guarded by
  `TestRemoveProjectMember_ConcurrentBreakGlass_EveryDeletedGrantHasOneRow_Postgres`.
- **An audit checkpoint and its high-water mark are written together.** The signed
  checkpoint row was committed first and the anti-rollback high-water mark afterwards, so a
  lost database acknowledgement or a failed mark write left a checkpoint above the mark
  until the next checkpoint write, and a failed mark write was only logged. Both are now
  written in one transaction, by the on-demand and the scheduled checkpoint writer; if
  either fails, neither is kept and the checkpoint request fails, and the next checkpoint
  write starts from the same state. Guarded by
  `TestAuditCheckpoint_RowAndHighWaterCommitTogether`.
