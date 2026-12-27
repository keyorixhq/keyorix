- **INV-STORE-sso-external-id-claim-column-scoped** The SSO email binding writes the
  SSO owner through `SetUserSSOOwnerIfMatches` — `UPDATE users SET sso_provider,
  sso_subject, external_id, updated_at WHERE id = ? AND` all three still hold what the
  caller read `AND deleted_at IS NULL` — never the full-row `UpdateUser`, and its caller
  re-reads the user afterwards so a login decision is made on the committed row, not on
  the snapshot read before the bind (INFOSEC-SSO-BINDING-1 replaced the earlier
  `ClaimUserExternalIDIfUnset`, which production no longer calls, with this write; the
  administrator unlink, `UnlinkUserSSO`, uses the same write). Why: #2699 — `resolveSSOUser` persisted its unlocked `GetUserByEmail`
  snapshot with a GORM `Save`, so against an account deleted after that read the upsert
  fallback wrote `deleted_at=NULL, is_active=true, account_state=active` and `CompleteSSO`'s
  gate then passed the stale struct, minting a session for a deleted account; the same
  window reverted a concurrent suspension, password change, MFA enable or lockout.
  Guard: `internal/core/guards` `TestResolveSSOUser_ClaimIsColumnScopedAndReReads` (structural,
  covers BOTH the write shape and the re-read) and
  `TestCTAReview_ResolveSSOUser_vs_DeleteUser_CrossReplicaPostgres` (pg-gated, asserts
  the row stays deleted AND that nothing login-capable is returned).
