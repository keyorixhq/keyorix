- **INV-CORE-legal-hold-place-ordered-against-audit-purge** A legal-hold placement commits
  even when its audit row is refused (the row is owed, INV-CORE-revocation-audit-owed), and the
  audit-log retention purge (`PurgeAuditLogs`) never deletes rows across a hold's placement:
  `PlaceLegalHold` and the purge each take the in-transaction named lock `legalHoldLockKey`
  (`"legal-hold"`) as the first statement of their transaction, and the purge reads the hold only
  after it. The placement takes it EXCLUSIVE (`lockNamedKeysInTxOn`, `LockNamedKeyInTx`); every
  deleter takes it SHARED (`refuseUnderLegalHoldInTx`, `LockNamedKeyInTxShared`), so deleters never
  wait for each other and a placement excludes them all (a shared placement would not).
  On PostgreSQL (READ COMMITTED) that lock is the only ordering: a purge that has already
  checked commits before the placement can, and one that has not waits for the placement's commit
  and then sees the hold. On SQLite every write transaction is `BEGIN IMMEDIATE`, which orders them
  already; the lock is a no-op there. Lifting a hold stays fail closed
  (INV-CORE-security-mutation-audit-same-tx) and takes no lock (a purge that reads a hold being
  lifted only refuses one more time). Why: AUDIT-OUTAGE-LEGALHOLD-1 (ask
  audit-outage-policy-1-legal-hold-place (a)); the audit-log purge commits when its own row is
  refused (`TestPurgeAuditLogs_RefusedPurgeRowStillLeavesSignedReAnchor`), so a hold that could not
  be placed during an audit outage left nothing able to stop it, and on PostgreSQL a hold committed
  between the purge's check and its delete went unseen. Guard:
  `TestPlaceLegalHold_AuditOutage_HoldCommitsRowOwedAndPurgeStopped` (hold commits, row pending, purge
  refused, lift under outage refused and the hold stays, backfill writes the row once),
  `TestPlaceLegalHold_ConcurrentPurgeThatCheckedFirst_CommitsBeforeTheHold`,
  `TestPlaceLegalHold_ConcurrentPurgeAfterTheInsert_SeesTheHold` (two replicas; SQLite always,
  PostgreSQL pg-gated and red without the lock). The same ordering holds for every other
  hard-delete that checks the hold in its own transaction (LEGALHOLD-PURGE-LOCK-1): the soft-delete
  purge (`PurgeExpiredSoftDeletes`), the data-retention purge (`PurgeExpiredComplianceRecords`, which
  keeps its early `legalHoldGuard` refusal) and the JIT access-expiry sweeps (`RemoveExpiredRoleGrants`,
  `RemoveExpiredShares`, hold-gated by their scheduler), and the two secret-version removals
  (INFOSEC-VERSION-RETENTION-1): the version limit's per-write trim (`pruneVersionsOverLimitTx`),
  which under a hold removes nothing but never refuses the write (the new version commits), and
  `PurgeOldSecretVersions`, which refuses with `ErrLegalHoldActive` (409). All seven, with
  `PurgeAuditLogs`, check through
  `refuseUnderLegalHoldInTx`, which takes the lock before it reads the hold. Before this, on
  PostgreSQL a hold committed between their check and their delete went unseen (the JIT sweeps did
  not check in the transaction at all). Guard: `legal_hold_purge_paths_lock_test.go`
  (`TestHoldOrderedDeleters_PlacementAfterTheCheck_CommitsAfterTheDelete`,
  `TestHoldOrderedDeleters_StartedAfterThePlacementInsert_SeeTheHoldAndDeleteNothing`, one subtest per
  deleter, including `purge-old-secret-versions`; the trim's own pair
  `TestVersionLimitTrim_PlacementAfterTheCheck_CommitsAfterTheWrite` and
  `TestVersionLimitTrim_StartedAfterThePlacementInsert_StoresTheVersionAndRemovesNothing`;
  SQLite always, PostgreSQL pg-gated and red without the lock) and, static and default-ci,
  `internal/core/guards` `legal_hold_ordered_deleters_guard_test.go`
  (`TestLegalHoldRefuseHelper_TakesTheLockBeforeTheRead`,
  `TestLegalHold_InTransactionReadsGoThroughTheLockedHelper`,
  `TestLegalHold_EveryBulkDeleteIsOrderedOrExempt`: every `Purge*`/`Prune*`/`DeleteExpired*`/`Delete*Before`
  storage call in package core runs after the helper in the same transaction body (a function literal,
  or the function's own body on the helper's tx argument), or its function is
  in `legalHoldExemptDeleters`). Exempt, one entry file each, with the line that puts them outside a
  hold's scope: `PruneLoginAttempts`, because login-attempt rows are rate-limit state, not evidence
  (server/scheduler_login_attempt_prune.go:19-22, "ephemeral rate-limit data (never legal evidence)",
  and docs/adr-040-distributed-rate-limiting.md:34-39, the limiter table must stay bounded);
  `PruneMFAStepUpGrants` (server/scheduler_mfa_stepup_grant_prune.go:28-33, the grant's creation is
  audited and never purged); and the three password-history trims (`applyNewPassword`,
  `completePasswordSetup`, `removeInvitationAcceptAccount`), which are part of a password change, not
  retention. Not covered: a bulk delete whose storage method is named outside those four shapes, or
  one issued outside package core (none today).
  Because the deleters share the lock it no longer orders them against each other: `PurgeAuditLogs`
  therefore takes `auditRetentionPurgeLockKey` EXCLUSIVE right after the hold check and before it
  reads the retention anchor, so two purges cannot both build their cumulative purged count on the
  same previous anchor. Guard: `TestPurgeAuditLogs_ConcurrentPurgesDoNotLoseThePurgedCount_Postgres`
  (pg-gated, red without the key: expected 8 purged, got 3).
