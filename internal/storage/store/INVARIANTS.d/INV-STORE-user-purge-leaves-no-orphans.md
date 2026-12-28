- **INV-STORE-user-purge-leaves-no-orphans** `PurgeDeletedUsersBefore` leaves no
  row that references a purged user except a classified historical record. Every
  column that holds a `users.id` (found from the reference edges restore checks and
  by column name: `user_id`, `subject_user_id`, `target_user_id`) is exactly one of:
  deleted by the purge's own statements (role and group membership, shares, PATs,
  secret ACLs, sessions), deleted in the same transaction through
  `UserPurgeCascades` (MFA secrets, recovery codes, step-up tokens and grants,
  challenges, reset requests about the user, WebAuthn credentials and sessions,
  password history and resets, IdP links, API and setup tokens, project
  memberships, access requests, notifications, settings, stats snapshots), with
  the children of those rows through `UserPurgeIndirectCascades`, set to 0 in the
  same transaction through `UserPurgeNullifies` (`secret_nodes.owner_id`, live and
  soft-deleted, `sod_policies.created_by`, `project_memberships.invited_by`: each
  gives the user it names something a reused id would inherit; every core
  check that compares one of these columns with the caller refuses 0, because
  machine identities act as user id 0: `secretOwnedBy`, `DeleteSoDPolicy`'s
  creator branch, `notifyMembershipActivated`), or kept
  as `backupfmt.HistoricalReferences` with Parent `users` and a reason (audit
  events, API call log, break-glass activations, approval sign-offs, version
  comments), which restore's dangling-reference check skips. Every actor column
  (an integer column named `*_by` or `*_by_user*`, and the polymorphic
  principal/recipient ids) is likewise purged, set to 0, historical, or kept as
  attribution in `UserPurgeAttributions` with a reason (no authorization check
  lets the user it names do more). The purge locks the eligible users rows first
  (PostgreSQL `FOR UPDATE`), so a restore arriving mid-purge waits and then finds
  no user. Every
  cascade delete re-applies the eligibility predicate, so a concurrent restore
  still wins. Why: FABLE-INFOSEC-DATA-1 F1. The purge kept a purged user's TOTP
  secret, recovery-code hashes, WebAuthn keys, password history and IdP subject,
  and every archive taken after a user purge was refused by `admin restore`
  (dangling `users` references, no override). Guard: `internal/backupfmt`
  `TestUserReferencesAreClassified` (derived from `storage.AllModels()`: fails on
  an unclassified, doubly classified or stale column and on an unlisted child of a
  purged table), `TestUserActorColumnsAreClassified` (the same for actor columns)
  and `TestUserPurge_LeavesNoDanglingReference` (one row in every
  table that references a user, purge, then restore's own check finds nothing);
  `internal/storage/store` `TestPurgeDeletedUsersBefore_ClearsSecretOwnershipBeforeIDReuse`,
  `TestPurgeDeletedUsersBefore_RemovesEveryUserPurgeCascade`,
  `TestPurgeDeletedUsersBefore_ClearsColumnsAReusedIDWouldInherit`,
  `internal/core` `TestDeleteSoDPolicy_ZeroCreatorNotMatchedByMachineActor`
  (the 0 refusal for `sod_policies.created_by`),
  `TestPurgeDeletedUsersBefore_ConcurrentRestoreWaitsAndFindsNoUser_Postgres`
  and `TestPurgeDeletedUsersBefore_CascadeFailureRollsBackThePurge` (SQLite, and
  PostgreSQL when `KEYORIX_TEST_PG_DSN` is set).
