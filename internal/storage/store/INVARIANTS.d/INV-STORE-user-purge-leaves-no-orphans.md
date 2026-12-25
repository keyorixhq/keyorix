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
  soft-deleted: ownership is an authority grant a reused id would inherit), or kept
  as `backupfmt.HistoricalReferences` with Parent `users` and a reason (audit
  events, API call log, break-glass activations, approval sign-offs, version
  comments), which restore's dangling-reference check skips. Every
  cascade delete re-applies the eligibility predicate, so a concurrent restore
  still wins. Why: FABLE-INFOSEC-DATA-1 F1. The purge kept a purged user's TOTP
  secret, recovery-code hashes, WebAuthn keys, password history and IdP subject,
  and every archive taken after a user purge was refused by `admin restore`
  (dangling `users` references, no override). Guard: `internal/backupfmt`
  `TestUserReferencesAreClassified` (derived from `storage.AllModels()`: fails on
  an unclassified, doubly classified or stale column and on an unlisted child of a
  purged table) and `TestUserPurge_LeavesNoDanglingReference` (one row in every
  table that references a user, purge, then restore's own check finds nothing);
  `internal/storage/store` `TestPurgeDeletedUsersBefore_ClearsSecretOwnershipBeforeIDReuse`,
  `TestPurgeDeletedUsersBefore_RemovesEveryUserPurgeCascade`
  and `TestPurgeDeletedUsersBefore_CascadeFailureRollsBackThePurge` (SQLite, and
  PostgreSQL when `KEYORIX_TEST_PG_DSN` is set).
