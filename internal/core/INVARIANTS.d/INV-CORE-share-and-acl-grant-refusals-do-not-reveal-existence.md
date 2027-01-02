- **INV-CORE-share-and-acl-grant-refusals-do-not-reveal-existence** A caller who may not
  share a secret (`ShareSecret`) or grant a secret ACL (`GrantSecretACL`) gets one status,
  one body and one audit outcome whether the secret exists and belongs to someone else or
  does not exist, and the same whether the recipient or grantee exists, is a project
  member, is unknown or is a soft-deleted user. `ShareSecret` runs the secret read gate
  (`requireSecretActionGate`, `secrets.read`) for a non-owner BEFORE the owner refusal: a
  caller who fails it gets `ErrShareSecretNotReadable`, which the handler writes as the
  route gate's own `403 Insufficient permissions` body (`sendShareGateDenied`), so it
  cannot be told from a missing secret. A non-owner who CAN read the secret keeps the
  owner-only message (#2976): the secret is already listed to them. `GrantSecretACL` reads
  the grantee's user row after the membership read and refuses a deleted or unknown user
  as a non-member, because the membership read counts a deleted user's surviving project
  grants and the ACL upsert never reads the user row. Why: OWNERSHIP-ORACLE-SHARE-1, the
  gap OWNERSHIP-ORACLE-1 (#3977) recorded: the guard did not know `userID` or
  `RecipientID`. Guard: `server/http/share_acl_oracle_test.go`
  (`TestShareSecret_SecretExistenceOracle`, `TestShareSecret_RecipientExistenceOracle`,
  `TestGrantSecretACL_SecretExistenceOracle`, `TestGrantSecretACL_GranteeExistenceOracle`),
  `share_unreadable_oracle_test.go` (`TestShareSecret_UnreadableCallerCannotProbeSecretIDs`)
  and `acl_deleted_grantee_oracle_test.go` (`TestGrantSecretACL_DeletedGranteeIsNotAMember`),
  all over the real router on SQLite and, with `KEYORIX_TEST_PG_DSN`, on Postgres; the last
  two red before the fix. Class guard: `TestTargetParamHandlersHaveOracleTests`
  (`internal/core/guards`), which fails on an exported core method that takes a target user
  next to an actor, or a `RecipientID` request, with no oracle test. **Not covered**: the
  methods in that guard's `targetParamNotSwept` list have no oracle test yet;
  `ShareSecretWithGroup`, `UpdateSharePermission` and `RevokeShare` use the same
  `requireShareAuthority` pattern and were not swept; the guard checks that the named test
  exists, not that it passes or how wide its matrix is; response timing was not measured.
