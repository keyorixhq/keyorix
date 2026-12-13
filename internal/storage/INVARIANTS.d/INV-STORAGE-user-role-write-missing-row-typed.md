- **INV-STORAGE-user-role-write-missing-row-typed** A write that targets one user row or one role row and
  matches nothing returns the typed sentinel, never an untyped "not found" string: `SetAccountState`,
  `SetPasswordHash`, `SetOneTimePasswordExpiry`, `UpdateLoginLockoutState` and `DeleteUser` wrap
  `storage.ErrUserNotFound`, `DeleteRole` wraps `storage.ErrRoleNotFound`, in `internal/storage/store`
  on SQLite and on Postgres (`i18n.T("ErrorUserNotFound"/"ErrorRoleNotFound")` text plus `%w`). The
  HTTP and gRPC layers map the sentinel to 404 / `NotFound`; an untyped error there is a 500 /
  `Internal` that hides a concurrent delete from the caller. Why: #5312. Guard:
  `internal/storage/store/local_missing_user_role_typed_test.go` (`TestMissingUserWrites_AreTypedNotFound`,
  `TestDeleteRole_MissingRoleIsTypedNotFound`), `server/http/handlers/missing_row_race_typed_test.go`
  and `server/grpc/services/missing_row_race_typed_test.go` (the race through the real handlers).
  **Not covered**: other tables. Their no-row branches that still return an untyped error are
  `local_dynamic.go` (dynamic-secret config), `local_audit.go` (anomaly alert), `local_webauthn.go`
  (credential), and the `RowsAffected != 1` checks in `role_permission_cache.go`, `local_sso.go`,
  `local_session_auth_liveness.go`, `local_audit_repair_row.go`, `local_sharing.go` and
  `local_secret_schedule_and_version.go`; each needs its own sentinel and a caller audit first.
