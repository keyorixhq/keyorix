- **INV-MW-restricting-change-clears-not-tombstones** A transition into a restricted but not
  login-blocked account state (`password_reset_required`, `pending_first_login`) CLEARS the
  account's auth-cache entries (`ClearTokenCacheIfCached`, core's `evictClearNarrowing`), never
  writes a negative tombstone: the credential still authenticates on the storage path and on
  gRPC, as a restricted session, so the cached HTTP answer is the exact status the storage path
  gives, on the replica that made the change and on any other. A slow-path validation that read
  the unrestricted account before the change cannot cache it afterwards: `clearedAt` makes
  `cacheSetValidatedGen` drop it, and a tie (same clock tick) goes to the clear. A cache hit
  refreshes `AccountState`/`Restricted` from a fresh read for a session and for a PAT (the PAT's
  owner, `CurrentPATAccess`), so a change made on another replica, which evicts nothing here,
  is visible on the next request. A login-blocked state (suspended, deprovisioned, any
  unrecognised value) and a revoked credential keep the tombstone and are refused at every
  point. A one-time-password reissue is both: it deletes every session (tombstoned) and restricts
  the account, whose PATs stay valid (cleared). Why: #5780, #5908 (the reissue tombstoned its PATs), the tombstone answered 401 for up to `invalidTokenTTL` where storage and
  gRPC accept a restricted session; the two-replica test then found a cached PAT keeping
  `Restricted=false` for up to `validTokenTTL` after a forced reset made on another replica.
  Guard: `internal/core/account_state_evict_mode_test.go:TestAccountStateEvictMode`;
  `auth_restrict_clear_race_test.go` (`TestRestrictingChange_ClearStopsStaleSlowPathWrite`,
  `TestCacheSetValidated_ClearOnSameTickWins`, `TestLoginBlockingChange_TombstoneStillRefuses`);
  `auth_reissue_stale_write_test.go:TestReissueOneTimePassword_StaleSlowPathWrite`;
  `server/http/auth_fsm_path_replica_test.go:TestAuthFSM_PathConsistencyAcrossReplicas`,
  `server/http/auth_fsm_path_oracle_test.go:TestAuthFSM_PathConsistency`.
