# ADR-139: A restricting decision wins a race with a permitting write (as built)

**Status:** Accepted (decision D-5 of FABLE-INFOSEC-RACE-1, 2026-12-25). Describes the rule and the code on main that follows it.
**Date:** 2026-12-25
**Related:** ADR-135 (session and impersonation lifecycle), `internal/core/INVARIANTS.md`.

## Context

A permitting write (a password change, a setup-link consume, a login's own state write) often decides what to write from a row it read before its transaction. A restricting decision (suspend, delete, remove, revoke, logout) can commit in between. If the permitting write then writes its decision unconditionally, it undoes the restriction without an audit row saying so. FABLE-INFOSEC-RACE-1 found three such writers on the account state (C12): ChangePassword, the setup-link consume and the password-expiry gate at login.

## Decision

When a restricting decision (suspend, delete, remove, revoke, logout) and a permitting write race, the restricting decision wins; the permitting write re-checks inside its transaction.

In practice:

- A permitting write that derives what it writes from an earlier read writes conditionally on what it read (for the account state, `SetAccountStateIfMatches` with the state read), or decides on a row it locked in the same transaction (`LockUserForUpdate`).
- On a mismatch it reads again inside the transaction and decides again. A restricting state found there (for the account state, every state `AccountLoginBlocked` blocks) refuses the permitting write, and nothing of it commits.
- A restricting decision never waits for or yields to a permitting write.

## As built

| Writer | Where | Pinned by |
|---|---|---|
| ChangePassword and the setup-link consume write the state through `SetAccountStateIfMatches`; on a mismatch they lock the row, refuse a blocked state with `ErrUserAccountStateConflict` (the password, session purge, link consume and session all roll back) and re-decide any other state. | `settlePasswordWriteState` in `internal/core/account.go`, called from `applyNewPassword` and `completePasswordSetup` (`internal/core/setup_consume.go`) | `internal/core/account_state_race_c12_test.go:TestC12_SetupConsume_vs_SuspendUser`, `internal/core/account_state_race_c12_test.go:TestC12_ChangePassword_vs_SuspendUser`, `internal/core/account_state_race_c12_test.go:TestC12_ChangePassword_StateMovedButNotBlocked_ReDecides` |
| The password-expiry gate writes `password_reset_required` only if the state is still the one the credential check returned; otherwise it writes nothing, owes no audit row and denies the login when the state found blocks it. | `enforcePasswordExpiryGate`, `setPasswordResetRequiredAfterMatch` in `internal/core/account.go` | `internal/core/account_state_race_c12_test.go:TestC12_PasswordExpiryGate_vs_SuspendUser`, `internal/core/account_state_race_c12_test.go:TestC12_PasswordExpiryGate_StateMovedButNotBlocked` |
| Every remaining core caller of the plain `SetAccountState` is listed with a checked reason (it locks the row, or writes a constant state). | `plainSetAccountStateCallers` in `internal/core/guards/plain_set_account_state_registry_guard_test.go` | `internal/core/guards/plain_set_account_state_registry_guard_test.go:TestPlainSetAccountState_EveryCallerIsClassified` |

The C12 tests run on SQLite and, with `KEYORIX_TEST_PG_DSN`, on PostgreSQL.

## Not covered here

Other permitting writes that race a restriction (purge and restore, liveness re-checks before a grant, step-up grants) are separate decisions of FABLE-INFOSEC-RACE-1. The rule above applies to them, but this ADR does not claim they follow it.
