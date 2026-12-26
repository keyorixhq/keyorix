- **INV-CORE-account-state-write-never-undoes-committed-suspension** A writer that decides
  the next `account_state` from a user row read before its transaction writes it through
  `SetAccountStateIfMatches` with the state it read, or decides on a row it locked in the
  same transaction (`LockUserForUpdate`). ChangePassword and the setup-link consume share
  `settlePasswordWriteState`: on a mismatch it locks the row, refuses a login-blocked state
  with `ErrUserAccountStateConflict` (the whole transaction rolls back: password, session
  purge, link consume, session) and re-decides any other state. The password-expiry gate
  writes nothing on a mismatch, owes no audit row and denies the login when the state found
  blocks it. Why: C12 (FABLE-INFOSEC-RACE-1, decisions D-1 and D-5, ADR-139): each of the
  three wrote its stale decision with the plain `SetAccountState` over a SuspendUser that
  committed after its read, reactivating the account with no `account.reactivated` row.
  Guard: `account_state_race_c12_test.go` (forced interleaving over two connection pools,
  SQLite and, with `KEYORIX_TEST_PG_DSN`, PostgreSQL) and
  `guards/plain_set_account_state_registry_guard_test.go:TestPlainSetAccountState_EveryCallerIsClassified`
  (every remaining plain caller listed with a checked reason).
  **Not covered**: account-state writes outside the core family (`server/admin` recover-admin
  locks the row itself) and permitting writes on other tables (purge/restore, step-up
  grants, liveness re-checks), which are separate decisions.
