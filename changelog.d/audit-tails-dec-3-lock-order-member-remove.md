### Fixed
- **Two audited writes in one transaction no longer stall another audited write on PostgreSQL.**
  A transaction that writes two audit rows (for example a role-set replace that adds two
  roles) and another audited transaction in the same server process could wait on each
  other for the 10 s audit write deadline, and then the second one's change was refused.
  The in-transaction audit append no longer takes a process-local mutex on PostgreSQL;
  the cluster-wide audit lock alone orders the appends. Guarded by
  `TestDirectAppend_PostgresTwoAppendsPerTxDoNotDeadlock`.
- **Removing a project member records every grant it deletes.** A role granted to the
  member while the removal was running could be deleted without a `role.removed` audit row.
  The removal now reads the member's grants inside its transaction, under the member's row
  lock that direct grants also take, so a grant made at the same time is either recorded
  as removed or applied after the removal. Guarded by
  `TestRemoveProjectMember_ConcurrentAssign_EveryDeletedGrantHasOneRow_Postgres`.
