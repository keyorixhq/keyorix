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

## Scope

ACCOUNT-STATE-TAILS-1 (2026-12-30) enumerated the permitting writes in `internal/core` and `internal/storage/store` that decide what they write from an earlier read of a user's account state or of a grant's liveness and are not in the tables above: purge and restore of a user, the liveness re-checks before a grant (role, group, machine, share, ACL, token, lease) and the step-up grants. The list was built from every caller of `requireActorActive` and `requireInviterActive` (the pre-transaction liveness read, #4159), every `LockUserForUpdate` caller, and the purge, restore, PAT and step-up writers. A read of the actor that a write never repeats inside its transaction is the race: a suspension committed between the read and the transaction let the grant commit after it.

The fix for the non-conforming rows is one check, `requireActorActiveInTx` (`actorActiveFence`, `internal/core/actor_active.go`): it locks the human actor's row inside the write's transaction and refuses when the account is inactive or `AccountLoginBlocked` blocks its state. It runs after the site's own locks (named keys, target rows), so the actor's row is taken last and out of the ascending user-row order; on PostgreSQL two mutual cross-grants can then deadlock, and PostgreSQL aborts one of them (fail closed). A machine actor and actor 0 (system) are not checked, as in `requireActorActive`.

| Site | Conforms | Reason | Pinned by |
|---|---|---|---|
| `RestoreUser` (`internal/core/users.go`), restore of the user's account state | yes | Undelete, account state and credential sweep in one transaction; the row is locked by the restore's own UPDATE and the state is written with `UpdateUserIfActiveStateMatches`. | `internal/core/guards/plain_set_account_state_registry_guard_test.go:TestPlainSetAccountState_EveryCallerIsClassified` |
| `RestoreUser`, liveness of the restoring actor | no, fixed | No actor liveness read at all in core (only the session check at the edge). Now checked in the restore's transaction when the actor is not the target. | `internal/core/account_state_race_actor_grant_test.go:TestActorGrantRace_vs_SuspendActor` |
| `PurgeExpiredSoftDeletes` (`internal/core/purge.go`) / `PurgeDeletedUsersBefore` (`internal/storage/store/local_purge.go`) | yes | Candidates locked `FOR UPDATE` in id order, deletes re-scoped by the still-eligible subquery, legal-hold key first; a restore that commits first removes the user from the purge. | `internal/storage/store/concurrency_purge_restore_race_test.go:TestConcurrency_PurgeDeletedUsersBefore_RestoreWinsRace`, `internal/storage/store/purge_restore_row_lock_postgres_test.go:TestPurgeDeletedUsersBefore_ConcurrentRestoreWaitsAndFindsNoUser_Postgres` |
| `CreateOwnPAT` (`internal/core/pat.go`), PAT issue vs suspend or delete of the owner | yes | Storage re-checks the owner (`requireLiveCredentialOwner`) in the insert's transaction; a PAT is also refused at use and swept on reactivation. | `internal/core/concurrency_credential_under_suspend_sqlite_test.go:TestCredentialUnderSuspend_CreatePAT_vs_SuspendUser_CrossReplicaSQLite` |
| Step-up grants: `verifyMFAStepUp`/`createStepUpGrant` (`internal/core/mfa_stepup.go`), `mfa_recovery_reauth.go`, WebAuthn re-auth (listed only; handlers not changed) | yes | The grant is refused at use by `userStillActiveForGrant` and purged after a suspend or delete commits; a grant written after the suspension is never honoured. | `internal/core/cta_review_stepup_grant_vs_suspend_postgres_test.go:TestCTAReview_StepUpGrant_vs_SuspendUser_CrossReplicaPostgres`, `internal/core/cta_review_stepup_grant_vs_delete_postgres_test.go:TestCTAReview_StepUpGrant_vs_DeleteUser_CrossReplicaPostgres`, `internal/core/reauth_grant_suspend_test.go:TestRequireReauth_GrantCreatedAfterSuspend_RefusedAtUse` |
| Role grant, target liveness (`grantTargetExistsFence`) | yes | The target's row is locked in the grant's transaction. A grant to a suspended target is allowed by design (it takes effect on reactivation). | `internal/core/account_state_race_actor_grant_test.go:TestActorGrantRace_ActiveActorStillGrants` |
| SSO system grant `assignUserRoleSystemGrant` (`internal/core/rbac_management.go`) | yes | The actor is the user logging in, granting to itself; a suspended account is refused at login and the grant is inert until it can log in. Login path, not changed here. | `internal/core/reauth_grant_suspend_test.go:TestRequireReauth_GrantCreatedAfterSuspend_RefusedAtUse` |
| `AssignUserRole` / `assignUserRole` (also `AddProjectMember`, membership activation, invitation accept) | no, fixed | Actor read before the transaction only. `actorActiveFence` is the last fence of the grant. | `internal/core/account_state_race_actor_grant_test.go:TestActorGrantRace_vs_SuspendActor` |
| `AssignUserRoleWithExpiry`, `AssignRoleToGroup`, `AssignGroupRoleWithExpiry` | no, fixed | Same; fence appended. | same |
| `AddUserToGroup` / `AddUserToGroupGlobal` (`internal/core/groups.go`) | no, fixed | Same; checked after the group key and the user's row. | same |
| `AssignMachineRole`, `IssueMachineToken` and its rotation (`internal/core/machine_token.go`) | no, fixed | Same; checked after the machine-row and project checks. | same |
| `CreateOIDCBinding` (`internal/core/oidc.go`) | no, fixed | Same; a binding hands a workload the machine's authority. | same |
| `ShareSecret`, `UpdateSharePermission` widening (`internal/core/sharing.go`) | no, fixed | Same; checked in the share's transaction. | same |
| `ShareSecretWithGroup` (`internal/core/group_sharing.go`) | no, fixed | No actor liveness read at all in core; now checked in the share's transaction. | same |
| `GrantSecretACL` (`internal/core/secret_acl.go`) | no, fixed | Actor read before the transaction only. | same |
| `ApproveAccessRequestWithExpiry` (`internal/core/invitations.go`) | no, fixed | The finalizing approver was read before the transaction only; the other approvers were already re-checked in it (`requireApprovalThresholdStillMetOn`). | same |
| `AssignPermissionToRole`, `UpdateRole` widening | no, fixed | Actor read before the transaction only; checked after the role-row lock. | same |
| `ApproveRiskException` (`internal/core/risk_exceptions.go`) | no, fixed | Actor read before the transaction only; an approval suppresses a violation. | same |
| `CreateUserAudited`, `CreateUserWithAssignments` (`internal/core/users.go`) | no, fixed | Actor read before the transaction only; the new account and its grants commit together. | same |
| `ActivateBreakGlass` (`internal/core/break_glass.go`) | no, fixed | The activating user was read before the transaction; the transaction locked the row but re-checked only membership. Liveness is now checked on that row. | same |
| `IssueLease` (`internal/core/dynamic_secrets.go`) | no, fixed | Issuer read before the mint only; the lease row now commits only with the issuer's row locked and active, and a refused lease's credential is revoked on the backend. | same |
| `SetUserRoles`, `SetProjectMemberRole` (`replaceUserRoleSet`, `swapUserRoleSet`, `internal/core/role_set_replace.go`) | no, fixed | Actor read before the transaction only; checked after `lockUserRowsOn` in both the additions-only and the swap transaction. | same |
| `RestoreGroup` (`internal/core/groups.go`) | no, fixed | Restoring a group reinstates its role grants; actor read before the transaction only. Checked after the admin-reinstatement ceiling. | same |
| `TransferSecretOwnership`, `ReassignOwnedSecrets` (`transferOwnership`, `internal/core/secret_ownership.go`) | no, fixed | Ownership is a grant; actor read before the transaction only. Checked first in the transaction; the bulk reassignment stops on the refusal and returns it. | same |
| `ApproveSecretAccessRequest` (`internal/core/classification_gate.go`) | no, fixed | The approval grants access to a classified secret; approver read before the transaction only. | same |
| `RestoreProject`, `RestoreEnvironment` (`internal/core/catalog.go`) | no, fixed | A restore hands back every grant scoped to the project or environment; actor read before the transaction only. | same |

Not permitting writes and so not in the table: the restricting writes that also read the actor first (revokes, rejections, deletes, `RevokeBreakGlass`, `RevokeRiskException`), secret edits that confer no access to anyone (ownership transfer and secret-access approval are grants and are in the table), and the MFA enrolment changes (`ActivateMFA`, `DisableMFA`, `RegenerateMFARecoveryCodes`), which change the subject's own second factor and grant nothing.

New callers of the pre-transaction liveness read are held to this table by `internal/core/guards/actor_liveness_fence_registry_guard_test.go:TestActorLiveness_EveryPreReadIsFencedOrClassified`: each one re-checks the actor in its transaction or is classified with a reason.
