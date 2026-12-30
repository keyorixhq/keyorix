- **INV-CORE-dual-control-grant-needs-k-distinct-eligible-approvers** An M-of-K access
  request (`ApproveAccessRequestWithExpiry`, K = `SetDualControlPolicy`) is granted at most
  once, and only when at least K DISTINCT approvers, none of them the requester, still may
  approve it at the moment the grant commits: the account is active and not login-blocked
  (a machine approver's identity is active), and it holds `roles.assign` and every
  permission of the requested role at the request's project. An approver's two concurrent
  approvals count once. K distinct eligible approvals never strand the request below the
  threshold, and a granted request holds exactly K approval rows when nobody's authority
  changed. This holds for every legal interleaving of two replicas' "count approvals" and
  "apply grant" steps. Why: RACE-DUALCONTROL-1. An approval row outlived its approver's
  authority (role removal, suspension and deletion all left it), so with one of two
  approvers of a 3-of-N request revoked, one further approval granted the role. The count
  now re-judges each approver (`countEligibleApprovalsOn`), and the grant transaction
  re-checks them as its last read (`requireApprovalThresholdStillMetOn`), so a revocation
  committing between the count and the grant rolls the grant back.
  Guard: `TestGrantRace_CrossReplicaPostgres` (`grant_race_registry_test.go`, entries
  `grant_race_entry_dual_control_k3_test.go`, `..._k4_test.go`,
  `..._revoked_approver_test.go`: thresholds 3 and 4, straddle and crossing, requester,
  same approver twice, approver role-removed / suspended / deleted, each under all six
  interleavings on Postgres with one `*gorm.DB` per replica). The per-request lock
  (`dualControlLockKey`) is load-bearing for the straddle shapes: with it removed (mutant
  tree), both replicas count K-2 others, both record a partial approval and the request
  strands pending with K distinct approvals, in all four interleaved orders at K=3 and
  K=4. The crossing shapes hold without it, because the existing-grant fence and the
  user_roles key refuse the second grant ("Role already assigned") and roll its approval back.
  **Not covered**: a change to the requested role's own permission bundle between approvals
  (the approvers are re-judged against the role as it is at grant time, which is the
  stricter reading); secret-scoped access requests (`ApproveSecretAccessRequest`), which
  have their own approval path.
<!-- section: Atomicity / transactions -->
