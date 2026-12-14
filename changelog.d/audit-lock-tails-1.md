### Fixed
- **Removing a project member also records a break-glass grant made during the removal.**
  A break-glass activation for the member that committed while the removal was running
  could be deleted without a `role.removed` audit row. The activation now takes the
  member's row lock first, the lock the removal holds while it lists and deletes the
  member's grants, so the activation either waits for the removal and survives it or is
  listed and recorded as removed. Guarded by
  `TestRemoveProjectMember_ConcurrentBreakGlass_EveryDeletedGrantHasOneRow_Postgres`.
