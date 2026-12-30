# Security mutations and where their audit row is written

AUDIT-TX-2 (follow-up to AUDIT-MUTATION-TX-1, #3297, which did this for secret
mutations) moved the grant-shaped mutations. AUDIT-TX-3 finished the list: the
mutations that were "not covered yet", and the revocations' owed-audit wiring.
REVIEW-1 found that `AssignUserRole` committed the grant and only then appended its
`role.assigned` row. A crash or a refused append between the two left a grant with
no audit record.

This document lists every security-relevant mutation in `internal/core` (and the
transport-side audits for project, environment and user create). For each, it gives
where the audit row is written, whether it is written in the mutation's own
transaction, and why. Every row is covered or has a stated reason in the last
section. The machine checks are `TestSecurityMutationAudit_RowExistsIffMutationCommitted`,
`TestSecurityMutationAudit3_RowExistsIffMutationCommitted` and
`TestRevocationAudit_EffectCommitsAndRowIsOwedNeverLost` (`internal/core`) and
`TestSecurityMutationAuditFailure_FailsClosedChangesNothing`,
`TestAuditTx3Mutation_AuditFailureFailsClosedChangesNothing` and
`TestAuditTx3Revocation_AuditFailureDoesNotBlockAndRowIsOwed` (`server/faultops`).
This table is the reviewed list behind them, not a guard of its own.

## The rule

- **Grant-shaped mutations** fail closed. They add access, a credential, a principal
  or a control change, or they change configuration whose silent change would blind
  or relax a control. Their audit rows are the last statements of the mutation's
  own transaction (`withAuditedMutation`, `internal/core/mutation_audit_tx.go`). A
  refused or panicking append returns `ErrMutationAuditUnavailable`, and the
  transaction rolls back.
- **Revocations** never block on the audit log (Andrei 2026-10-14) and never lose
  their row (AUDIT-TX-3). They go through `withOwedAuditMutation` /
  `runOwedAuditMutation` (`internal/core/audit_owed.go`): the audit writers inside
  the transaction record a `pending_audit_events` row instead of appending, so the
  change and the record of the row it owes commit together. After the commit (and
  after any auth-cache eviction, so the audit log never delays a revocation taking
  effect) each owed row is appended and its record claimed in one transaction. A
  refused append leaves the record for `BackfillPendingAuditEvents`, loudly (#3345:
  `SECURITY:` log line, `audit_owed_failures`, the pending count in
  `GET /api/v1/system/info`). If even the record cannot be written, the revocation
  still commits and the row is attempted directly (logged as NOT queued if that
  fails too). A crash between the commit and the append loses nothing: the record
  committed with the effect.
- **Updates classified per call** (REVIEW-2 on #3367). `UpdateRole` and
  `UpdateSharePermission` can widen access or narrow it. They decide from what the
  update actually changes, read inside its own transaction: one that only grants is
  grant-shaped and fails closed; one that only narrows (removes permissions,
  write→read, sets or shortens an expiry) or changes no access is a revocation or
  neutral, never blocked by the audit log, its rows owed (`withOwedAuditMutation`);
  one that does both is split, the narrowing first (MERGE-FIX-3482K, see "Mixed
  requests"). The web role editor (`PUT /api/v1/roles/{id}`) can therefore strip a
  permission during an audit outage. Guards:
  `TestSecurityMutationAudit_UpdateRole_ByDirection`,
  `TestSecurityMutationAudit_UpdateSharePermission_ByDirection` (`internal/core`,
  SQLite and PostgreSQL), `TestRoleEditorUpdate_AuditFailure_ByDirection`,
  `TestShareUpdate_AuditFailure_ByDirection` (`server/faultops`, REST and gRPC).
  - **The classification must hold until the write** (SHARE-CAS-1). A
    classification is only true if no other writer can change what it read before
    the update writes. `UpdateSharePermission` reads the share with
    `LockShareRecordForUpdate` (`SELECT … FOR UPDATE` on PostgreSQL), so a
    concurrent update or revoke of the share waits for its commit. A preserved
    expiry and the "expired share" check use the same locked row. Before this, on
    PostgreSQL READ COMMITTED, a narrowing committing between the read and the
    UPDATE turned an update classified neutral into write over read (or a stale
    expiry over a shortened one) with only a best-effort row. SQLite needs no lock:
    its write transactions are `BEGIN IMMEDIATE`. A split share update locks again
    in its second commit. `UpdateRole` classifies from the permission set it reads
    and changes in the same transaction; its second commit (a mixed update) reads
    the set again and also removes what a concurrent writer added since, fail
    closed. Group shares go through `UpdateSharePermission` too; a re-share
    of an existing share (`ShareSecret`'s upsert) is not classified (always fail
    closed). Guards (pg-gated, two replicas on their own connections):
    `TestCTAReview_UpdateSharePermission_NeutralVsConcurrentNarrowing_CrossReplicaPostgres`,
    `TestCTAReview_UpdateSharePermission_PreservedExpiryVsConcurrentShortening_CrossReplicaPostgres`;
    default CI: `TestUpdateSharePermission_ClassifiesFromALockedRead`,
    `TestLockShareRecordForUpdate_DialectMatchedLocking`.
- **State transitions with a known direction** pick the rule from the target state
  (`auditedByDirection`): account state into suspended/deprovisioned/restricted and
  machine suspend/revoke are revocations; back to active is a grant. `UpdateUser`
  deactivating is a revocation unless the same request changes the username or
  email (then it widens, so it fails closed), every other `UpdateUser` is fail
  closed. A SCIM user update that deactivates a user who is active, with no email
  change in the request, is a revocation; any other (a reactivation, an email
  change, `active=false` on a user already inactive) fails closed. A SCIM group
  change that only removes members is a revocation; one that adds a member or
  renames the group fails closed.
- **External side effects** (notifications, setup-link email, upstream lease
  revocation) stay after the commit and after the audit row.

"Before" means the mutation committed first and the row was appended after the
commit, through `c.storage` or by the transport. "In tx" means the row is written
through the transaction handle and commits together with the mutation. "Owed" means
the revocation commits with a pending-audit record of its row (above).

Project, environment, and alert-escalation-policy rows are written by core only when
the transport tagged the request context with `WithMutationAuditActor`; the HTTP and
gRPC handlers do and no longer write them. An untagged internal caller writes no row
from core, as before, so there are no duplicates.

## Grant-shaped: in the mutation's transaction (fail closed)

| Operation | Core function | Audit row | Before | Now |
|---|---|---|---|---|
| Direct role grant | `AssignUserRole` → `grantUserRoleAudited` | `role.assigned` | after commit | in tx (AUDIT-TX-2) |
| SSO group-mapped grant | `assignUserRoleSystemGrant` | `role.assigned` | after commit | in tx |
| SSO group membership add (reconcile) | `reconcileSSOGroupAdditions` → `addUserToGroupSSOGrant` | `group.member_added` | none | in tx; a refused row refuses the IdP login (503) (FIX-AUDIT-OUTAGE-SSO-GRANTS-1) |
| SSO link by verified email (first federation) | `resolveSSOUser` → `bindSSOOwner` → `SetUserSSOOwnerIfMatches` | `auth.sso_linked` (user id and provider; no email, no subject) | none | in tx; a refused row leaves the account with no SSO owner and refuses the IdP login (503) (FIX-AUDIT-OUTAGE-SSO-GRANTS-1; owner columns since INFOSEC-SSO-BINDING-1) |
| SSO unlink (administrator) | `UnlinkUserSSO` → `SetUserSSOOwnerIfMatches` | `auth.sso_unlinked` (actor, target, provider; no subject) | new | in tx; a refused row leaves the owner in place (503) (INFOSEC-SSO-BINDING-1) |
| Baseline role backfill | `grantBaselineRoleBackfill` | `role.assigned` (backfill) | after commit | in tx |
| JIT user grant | `AssignUserRoleWithExpiry` | `role.assigned` | after commit | in tx |
| Group role grant (permanent, JIT) | `AssignRoleToGroup`, `AssignGroupRoleWithExpiry` → `grantGroupRoleAudited` | `role.group_assigned` | after commit | in tx |
| Permission into role | `AssignPermissionToRole` | `permission.assigned` | after commit | in tx |
| Role create | `CreateRole` | `role.created` + `permission.assigned`×n | after commit | in tx |
| Role update (incl. permission set) | `UpdateRole` | `role.updated` + `permission.removed/assigned`×n | after commit | in tx when it only assigns; owed when it only removes permissions or changes the description; removals owed then additions in tx when it does both (see "Updates classified per call", "Mixed requests"); classified from the permission set read in the same transaction (SHARE-CAS-1) |
| Group membership add | `AddUserToGroup` | `group.member_added` | after commit | in tx |
| Project member add | `AddProjectMember` → `AssignUserRole` | `role.assigned` | after commit | in tx |
| Access-request approval grant | `finalizeAccessRequestApproval` | `role.assigned` + `access_request.approved` | after commit | in tx |
| Break-glass activation | `activateBreakGlassLocked` | `role.assigned` + `break_glass.activated` | after commit (activated: outside the lock) | in tx; when only the append fails, degraded with owed records in the same tx (BREAKGLASS-OWED-1, `activateBreakGlassDegraded`) |
| Share create (user, group) | `ShareSecret`, `ShareSecretWithGroup` | `share_created` / `group_share_created` | after commit | in tx |
| Share update | `UpdateSharePermission` | `share_updated` / `group_share_updated` | after commit | in tx when it only widens (read→write, later expiry, expiry cleared); owed when it only narrows or changes nothing; narrowing owed then the rest in tx when it does both (see "Updates classified per call", "Mixed requests"); classified from the share row read under `FOR UPDATE` in each transaction (SHARE-CAS-1) |
| Secret ACL grant | `GrantSecretACL` | `secret.acl_granted` | after commit | in tx |
| Machine identity create | `CreateMachineIdentity` | `machine_identity.created` | after commit | in tx |
| Machine token issue / rotate | `IssueMachineToken` | `machine_identity.token_issued` / `token_rotated` | after commit | in tx |
| Machine role grant | `AssignMachineRole` | `machine_identity.role_granted` | after commit | in tx |
| PAT create | `CreateOwnPAT` | `pat.created` | after commit | in tx |
| User create with assignments | `CreateUserWithAssignments` | `user.created` | after commit | in tx |
| User create (admin, setup link, one-time password) | `CreateUserAudited` | `user.created` | transport / caller, after commit | in tx |
| Project create | `CreateProject`, `CreateProjectWithEnvs` with `WithMutationAuditActor` | `project.created` | transport, after commit | in tx |
| Environment create | `CreateEnvironment` with `WithMutationAuditActor` | `environment.created` | transport, after commit | in tx |
| SoD policy create / delete | `CreateSoDPolicy`, `DeleteSoDPolicy` | `sod.policy_created` / `sod.policy_deleted` | after commit | in tx |
| Secret access schedule replacement (AUDIT-CONNECT-FAILCLOSED-1; the FIRST schedule only narrows and is owed) | `SetSecretSchedule` with `WithMutationAuditActor` | `secret.schedule_set` | transport, after commit with the result discarded | in tx |
| Secret access schedule delete (AUDIT-CONNECT-FAILCLOSED-1; no schedule = readable at any time) | `DeleteSecretSchedule` with `WithMutationAuditActor` | `secret.schedule_deleted` | transport, after commit with the result discarded | in tx |
| Secret create/update/rotate/rollback/delete | (#3297) | `secret.*` | – | in tx (already) |
| **Untagged secret mutations** (scheduler and bulk rotate, copy, CLI bulk delete, folder create, classify, bulk rename, extend-expiring, move, ownership transfer) | `mutationAuditRowFor` always derives the row (AUDIT-FAILCLOSED-SECRETS-1, #4719) | `secret.*`, `folder.created`, `secret.moved`, `secret.owner_transferred` | none, or after commit with the result discarded | in tx |
| **Auto-rotation config, dependencies, retention override** | `SetSecretAutoRotate`, `Add/RemoveSecretDependency`, `SetSecretRetentionOverride` (#4718) | `secret.auto_rotate_config`, `secret.dependency_added/removed`, `secret.retention_override_set` | after commit | in tx; unbinding a rotation backend is owed |
| **Environment clone / copy** | `CloneEnvironment`, `CopyEnvironmentSecrets` (#4718) | `environment.clone_started` / `environment.secrets_copy_started` before, per-secret `secret.created` in tx, summary after | after commit | started row fail-closed before the first copy |
| **Project update** (incl. turning the MFA requirement off) | `UpdateProject` | `project.updated`, `project.mfa_requirement_enabled/disabled` | transport / after commit | in tx (AUDIT-TX-3); the MFA row is written for every caller, `project.updated` for a tagged one. Turning the MFA requirement ON restricts access and is owed instead (Revocations table); with a rename in the same call it is split ("Mixed requests") |
| **Project restore** | `RestoreProject` | `project.restored` + `machine_identity.activated`×n | after commit | in tx |
| **Environment restore** | `RestoreEnvironment` | `environment.restored` | after commit | in tx |
| **Group create / update** | `CreateGroup`, `UpdateGroup` | `group.created` / `group.updated` | after commit | in tx |
| **Group restore** | `RestoreGroup` | `group.restored` | after commit | in tx |
| **User update** (anything but a deactivation that leaves username and email alone: profile, email, username, re-activate flag; a deactivation that also changes the username or email) | `UpdateUser` (also `UpdateOwnProfile`) | `user.updated` | after commit | in tx |
| **User reactivate** | `ReactivateUser` → `setAccountState` (to active) | `account.reactivated` | after commit | in tx |
| **User restore** | `RestoreUser` | `user.restored` | after commit | in tx |
| **User unlock** (admin clears the login lockout) | `UnlockUser` | `account.unlocked` | after commit | in tx (UNLOCK-AUDIT-1, #3599) |
| **Secret resume** (a suspended secret becomes readable again) | `ResumeSecret` | `secret.resumed` | after commit | in tx, after the live-project check (UNLOCK-AUDIT-1, #3599) |
| **OTP reissue** (the credential half) | `ReissueOneTimePassword` | `user.one_time_password_reissued` | after commit | in tx, after the owed narrowing commit ("Mixed requests") |
| **SCIM user provision** | `ProvisionSCIMUser` | `scim.user_provisioned` | after commit | in tx |
| **SCIM first IdP login** (pending_first_login -> active, restricted to access granted) | `completeIdPFirstLogin` (CompleteSSO / CompleteSAML) | `scim.first_login_completed` | after commit | in tx |
| **SCIM user update** (anything but deactivating an active user without an email change: includes active=false on an inactive user and active=false with an email change) | `UpdateSCIMUser` | `scim.user_updated` | after commit | in tx |
| **SCIM group provision / replace / patch** (adds a member or renames) | `ProvisionSCIMGroup`, `ReplaceSCIMGroup`, `PatchSCIMGroup` | `scim.group_provisioned` / `scim.group_updated` | after commit; rename a separate commit | in tx; the rename moved into the membership transaction |
| **Invitation create** (project, global, with or without link) | `InviteToProject[WithLink]`, `InviteGlobal[WithLink]` | `invitation.created` | after commit | in tx (the setup-link variants: in the invitation + token transaction) |
| **Access request create** (project, secret) | `RequestProjectAccess`, `RequestSecretAccess` | `access_request.created` / `.secret_created` | after commit | in tx |
| **Access request partial approval** | `recordPartialApproval` | `access_request.approval_recorded` | after commit | in tx |
| **Secret access request approval** | `ApproveSecretAccessRequest` | `access_request.secret_approved` | after commit | in tx |
| **Notification channel create / update / delete** | `CreateNotificationChannel`, `UpdateNotificationChannel`, `DeleteNotificationChannel` | `notification_channel.*` | after commit | in tx |
| **Notification channel retry policy** | `SetNotificationRetryPolicy` | `notification_channel.retry_policy_updated` | after commit | in tx |
| **Anomaly config** | `UpdateAnomalyConfig` | `anomaly_config.updated` | after commit | in tx |
| **Rotation policy create / update / delete** | `CreateRotationPolicy`, `UpdateRotationPolicy`, `DeleteRotationPolicy` | `rotation_policy.*` | after commit | in tx |
| **Alert escalation policy create / update / delete** | `CreateAlertEscalationPolicy`, `UpdateAlertEscalationPolicy`, `DeleteAlertEscalationPolicy` | `alert_escalation_policy.*` | transport, after commit | in tx (tagged) |
| **Risk exception create / approve** | `CreateRiskException`, `ApproveRiskException` | `risk.exception_created` / `.exception_approved` | after commit | in tx |
| **Legal hold lift** (placing one is owed since AUDIT-OUTAGE-LEGALHOLD-1: it only stops purges and must be placeable during an audit outage; ask audit-outage-policy-1-legal-hold-place (a), INV-CORE-legal-hold-place-ordered-against-audit-purge) | `LiftLegalHold` (`PlaceLegalHold` owed) | `.legal_hold_lifted` (`data.legal_hold_placed` owed) | after commit | in tx |
| **Machine / token classification** | `ClassifyMachineIdentity`, `ClassifyMachineToken` | `machine_identity.classified` / `.token_classified` | after commit | in tx |
| **Access review campaign open / close** | `OpenAccessReviewCampaign`, `CloseAccessReviewCampaign` | `access_review.campaign_opened` / `.campaign_closed` | after commit | in tx |
| **Dynamic-secret admin DSN replace** (DYNAMIC-ADMIN-DSN-1) | `UpdateDynamicSecretConfigAdminDSN` | `dynamic_secret.config_admin_dsn_updated` (no DSN in it) | new | in tx |

Risk closed: a crash or a refused append after the commit left these changes with
no audit record. That includes an emergency self-elevation (break-glass), a new
credential (PAT, machine token), a new admin-capable principal (user create with
assignments), a changed account email (the password-reset anchor), a silently
repointed or disabled alert channel, a relaxed rotation policy or a lifted legal
hold.

## Mixed requests: two commits, narrowing first (MERGE-FIX-3482G)

A request that narrows access AND widens it (Andrei 2026-10-20, ask
3482-mixed-request-rule (a); INV-CORE-mixed-request-split, `audit_split.go`) commits
the narrowing alone first (owed, never blocked by the audit log) and the rest second
(fail closed). Each part's direction is decided against the row read under the
call's lock. If the second commit fails the narrowing stays and the answer is HTTP
503 / SCIM 503 / gRPC Unavailable with `code: mutation_partially_applied`,
`revocation_applied: true`, `remainder_applied: false`; a retry is safe.

| Request | Core function | Commit 1 (owed) | Commit 2 (fail closed) |
|---|---|---|---|
| Deactivate + username/email change | `UpdateUser` | deactivation, `user.updated` "deactivated user …" | identity change, `user.updated` |
| SCIM active=false (active user) + email change | `UpdateSCIMUser` | deactivation, `scim.user_updated` "SCIM deactivated user …" | email/displayName, `scim.user_updated` |
| SCIM PATCH removals (current members) + adds/rename | `PatchSCIMGroup` | removals, `scim.group_updated` "(-n members)" | rename + adds, `scim.group_updated` "(+n members)" |
| SCIM PUT removals (current members) + adds/rename | `ReplaceSCIMGroup` | removals, `scim.group_updated` | rename + adds, `scim.group_updated` "(members=n)" |
| MFA requirement on + rename/description | `UpdateProject` (`updateProjectSplit`) | `project.mfa_requirement_enabled` | rename, `project.updated` (tagged caller) |
| OTP reissue | `ReissueOneTimePassword` | restricted state + sessions ended, `user.one_time_password_reissue_restricted` | password, expiry, lockout reset, `user.one_time_password_reissued` |
| Machine token rotation (`replace_credential_id`) | `IssueMachineToken` → `rotateMachineToken` | old credential revoked (and evicted), `machine_identity.token_revoked` | new credential, `machine_identity.token_rotated` |
| Role update: permissions removed + added (MERGE-FIX-3482K) | `UpdateRole` | removals, `permission.removed`×n | description + additions, `role.updated` + `permission.assigned`×n |
| Share update: lower permission + later/cleared expiry, or the reverse (MERGE-FIX-3482K) | `UpdateSharePermission` | the narrower value of each part, `share_updated` / `group_share_updated` | the requested share, `share_updated` / `group_share_updated` |
| Role-set replacement: roles removed + added (#3488) | `SetUserRoles` → `replaceUserRoleSet` | removals, `role.removed`×n (the additions' SoD check runs on the set they leave) | additions, `role.assigned`×n |
| Member role change: other project roles removed + the new one granted (#3488) | `SetProjectMemberRole` → `replaceUserRoleSet` | removals, `role.removed`×n | the new role, `role.assigned`; a swap of the project's only administrator is ONE fail-closed transaction instead (its removals alone would strand the project) |

## Revocations: never blocked, row owed in the same transaction (AUDIT-TX-3)

All of these commit with a `pending_audit_events` record of the row they owe, then
append it after the commit and any cache eviction (`withOwedAuditMutation`,
`runOwedAuditMutation`). Before AUDIT-TX-3 they wrote a plain best-effort row after
the commit with no record: a refused append or a crash lost the row for good.

| Operation | Core function | Audit row |
|---|---|---|
| Role removal (global admin path included) | `RemoveUserRole` → `removeUserRoleUnguarded`, `removeGlobalAdminRoleIfApplicable` | `role.removed` |
| Group role removal | `RemoveRoleFromGroup` | `role.group_removed` |
| Permission removal | `RemovePermissionFromRole` | `permission.removed` |
| Role delete | `DeleteRole` | `role.deleted` |
| Group member removal, group delete (incl. SCIM group delete) | `RemoveUserFromGroup`, `DeleteGroup`, `DeprovisionSCIMGroup` | `group.member_removed`, `group.deleted`, `scim.group_deprovisioned` |
| Project member removal | `RemoveProjectMember` | `role.removed`×n |
| Share revoke, self-removal, expiry sweep | `RevokeShare`, `RemoveSelfFromShare`, `RemoveExpiredShares` | `share_revoked`, `share_self_removed`, `share.expired` |
| Secret ACL revoke | `RevokeSecretACL` | `secret.acl_revoked` |
| Machine suspend / revoke | `TransitionMachineIdentity` (to suspended/revoked; to active is a grant, fail closed) | `machine_identity.suspended/revoked` |
| Machine token revoke, machine role removal | `RevokeMachineToken`, `RemoveMachineRole` | `machine_identity.token_revoked`, `.role_removed` |
| PAT revoke (own, admin bulk, expired bulk) | `RevokeOwnPAT`, `RevokeAllPersonalAccessTokensForUser`, `BulkRevokeExpiredOwnPATs` | `pat.revoked`, `user.credentials_revoked` |
| Session revoke (own, admin, bulk) | `RevokeOwnSession`, `RevokeUserSessions`, `DeleteSessionsForUserExcept` | `session.revoked`, `account.sessions_revoked`, `user.credentials_revoked` |
| User suspend / restrict | `setAccountState` (to suspended, deprovisioned, password-reset-required) | `account.suspended`, … |
| User deactivate (with a username/email change: split, "Mixed requests"), delete | `UpdateUser` (deactivating branch), `DeleteUser` | `user.updated`, `user.deleted` |
| SCIM user deactivate (active user; with an email change: split), deprovision | `UpdateSCIMUser` (active=false), `DeprovisionSCIMUser` | `scim.user_updated`, `scim.user_deprovisioned` |
| Project delete (cascade, machine-identity suspension) | `DeleteProject` | `project.deleted` + `machine_identity.suspended`×n (the cascade events are owed for every caller, `project.deleted` for a tagged one) |
| Environment delete | `DeleteEnvironment` (tagged) | `environment.deleted`; the secret-guard named lock is taken around the transaction and the row is settled after it is released |
| Project MFA requirement turned on (with a rename: split) | `UpdateProject` | `project.mfa_requirement_enabled` (+ `project.updated` for a tagged caller when nothing else changes) |
| Break-glass revoke | `RevokeBreakGlassActivationAtomic` | `role.removed` + `break_glass.revoked` |
| JIT expiry sweep (roles) | `RemoveExpiredRoleGrants` | `role.expired` |
| Invitation revoke, access request withdraw and reject (a narrowing decision is never blocked, ask 3482-reject-access-request-direction) | `RevokeInvitation`, `WithdrawAccessRequest`, `RejectAccessRequest` | `invitation.revoked`, `access_request.withdrawn`, `access_request.rejected` |
| Risk exception revoke | `RevokeRiskException` | `risk.exception_revoked` |
| Access review revoke decision (FIX-AUDIT-OUTAGE-NARROWING-1 G16) | `DecideAccessReviewItem` | `role.removed` + `access_review.revoked` (in tx since #2676; owed since G16, the sink used to be best effort) |
| Access review grant revoke (G17) | `RevokeAccessReviewGrant` | `role.removed` + `access_review.revoked` (the decision row used to be appended best effort after the commit) |
| Dynamic lease revoke, revoke-all (G18) | `RevokeLease`, `RevokeLeasesForConfig` | `dynamic_lease.revoked`: the lease's revocation columns and the record commit together; a target drop whose lease row vanished owes its row from a transaction of its own. Before, #2406 failed the call on a refused row, after the target credential was dropped |
| Password-expiry gate (G19) | `setPasswordResetRequiredAfterMatch` (from `Login`) | `account.password_reset_required` (system actor; there was no row at all) |
| Setup-only session end (G20) | `EndSetupSessionIfComplete` | `account.setup_completed` with the purge of every session of the account (appended best effort after the purge before) |

The `UpdateUser` deactivation branch used to write its failure audit from inside its
own transaction, which could deadlock on SQLite (DEADLOCK-SHAPE-1: the
write gate the transaction holds). That is fixed on main
(`TestUpdateUser_DeactivationCleanupFailure_AuditedAfterCommit`); AUDIT-TX-3 moves
its `user.updated` row to the owed record and adds
`TestUpdateUser_DeactivateAuditInOwnTransaction_NoSQLiteDeadlock` for the shape.

## Remaining, with the reason each is not in a fail-closed or owed transaction

- **Not remaining, kept as a pointer: MFA and WebAuthn credential enrolment and removal,
  step-up grants, re-auth.** AUDIT-FAILCLOSED-MFA-1 (#4718, #4963) moved them out of this
  list, and since then each commits with its audit row or owes it. Fail-closed (a refused row rolls the change back and
  REST answers 503 `audit_unavailable`, except where noted):
  MFA enrolment start, activation, disable (also by recovery code, which stays unused) and
  recovery-code regeneration (`TestMFAFactorAudit_BeginEnrollment_AuditOutageStoresNoSecret`,
  `_Activate_AuditOutageLeavesMFAOff`, `_Disable_AuditOutageLeavesMFAOn`,
  `_DisableWithRecoveryCode_AuditOutageLeavesMFAOnAndTheCodeUnused`,
  `_RegenerateRecoveryCodes_AuditOutageKeepsTheOldSet`); passkey registration and removal of
  the last passkey (`TestWebAuthnLifecycleAudit_Register_AuditOutageAddsNoPasskey`,
  `_Delete_AuditOutageKeepsThePasskey`, `_DeleteLast_StaleNotLastReadStillFailsClosed`); the
  WebAuthn re-auth grant, the restricted-read step-up grant and the TOTP/recovery-code re-auth
  that licenses a factor change (no grant is issued and the caller is denied like a wrong code,
  never 503: `TestStepUpGrantAudit_FinishWebAuthnReauth_AuditOutageIssuesNoGrant`,
  `_VerifyMFAStepUp_AuditOutageIssuesNoGrant`,
  `_RequireReauth_AuditOutageRefusesTheFactorChange`); the display record of an approved MFA
  reset and of a reissued one-time password (`TestCredentialDisplay_ApproveMFAReset_AuditOutageResetsNothing`,
  `_ReissueOTP_AuditOutageIssuesNoPassword`). Owed, never blocked, because they narrow access:
  removal of one of several passkeys, a clone-detected passkey disable and the revoke of an
  undelivered step-up grant
  (`TestWebAuthnLifecycleAudit_DeleteNotLast_AuditOutageRemovesAndOwesTheRow`,
  `_CloneDisable_AuditOutageStillDisablesAndOwesTheRow`,
  `TestStepUpGrantAudit_RevokeUndeliveredGrant_AuditOutageStillRevokesAndOwesTheRow`;
  INV-CORE-revocation-audit-owed). The invariant is
  INV-CORE-security-mutation-audit-same-tx (`internal/core/INVARIANTS.d/`); the closure rows
  are `docs/security-closures.d/AUDIT-FAILCLOSED-MFA-1-*.tsv`. The login
  completions, sessions, impersonation and SSO moved with AUDIT-FAILCLOSED-LOGIN-1
  (below); the password-only login's `auth.login` moved with AUDIT-OUTAGE-FOLLOWUP-1
  item 3 (it commits with its session); `ChangePassword` and the setup-link issue
  (`setup_token.issued`) are fail-closed rows of the login table below since
  AUDIT-PWCHANGE-1.
- **Bulk access request approve/reject summaries**
  (`access_request.bulk_approve_attempted` / `bulk_reject_attempted`): best effort by
  design. The summary changes nothing; every request in the batch goes through the
  single-request path, an approval failing closed with `access_request.approved` and a
  rejection owing `access_request.rejected`, each in its own transaction. A refused
  summary hides no decision and a refused per-request row decides that request as the
  single path does. The bulk functions commit nothing through storage themselves, so
  the post-commit discard guard has no hit for them and no exemption file. Verified
  (AUDIT-INVENTORY-REPRO-1): `internal/core/bulk_access_request_summary_audit_test.go`
  (`TestBulkApprove_SummaryRowRefused_EveryApprovalKeepsItsOwnRow`,
  `TestBulkApprove_PerRequestRowRefused_NothingGranted`,
  `TestBulkReject_SummaryRowRefused_EveryRejectionKeepsItsOwnRow`,
  `TestBulkReject_PerRequestRowRefused_RejectedAndRowOwed`, SQLite and Postgres).
- **Access-review campaign proxy path**: the `/system` proxy path was deleted under
  ADR-108 (Phase 6), together with its `AuditCampaignCreated` helper; the human path
  above is covered and is the only campaign-open path.
- **Operator-configured startup settings** (`SetPasswordPolicy`, `SetSessionTTLs`, …):
  process configuration read at start, not runtime mutations;
  `security.posture_setting_changed` records a change between starts, and since #4718
  the snapshot it diffs against is saved in the same transaction as those events, so a
  refused event is reported again at the next start. Verified (AUDIT-INVENTORY-REPRO-1):
  `internal/core/TestGovernanceRetentionAuditRows_ChangeCommitsWithItsRowOrNothing`,
  subtests `posture-snapshot/sqlite` and `posture-snapshot/postgres`
  (`postureSnapshotOutage`).
- **Lease revoke**: owed since FIX-AUDIT-OUTAGE-NARROWING-1 G18 (Revocations, above).
  Config create / classify / enable / disable and lease renew moved into fail-closed
  or owed transactions with #4718 (below).
- **`user.deactivation_cleanup_failed`**: a diagnostic failure record written after
  the deactivation commits; losing it loses no security-relevant fact (the
  deactivation row itself is owed).

Moved out of this list by AUDIT-INVENTORY-REPRO-1 (reproduced with a refused append):

- **Invitation accept's automatic sign-in**: was a real gap. `mintLoginSession` wrote
  no core row and the transport's `auth.login` comes after delivery and is best effort,
  so with it refused the invitee held a live session no row recorded. The session now
  commits with `invitation.accept_signed_in` (`mintAuditedLoginSession`, the shape of
  the second-factor logins); a refused row leaves no session and the accept answers
  "log in with your new password" (`ErrInvitationAcceptedSignInFailed`), the account,
  grant and accepted invitation kept
  (`internal/core/TestCompleteInvitationAccept_SignInRowRefused_NoSessionAcceptKept`,
  `TestCompleteInvitationAccept_SignInRowCommitsWithSession`).

## #4718 governance rows (AUDIT-FAILCLOSED-GOVERN-2)

| Change | Function | Row(s) | Shape |
|---|---|---|---|
| OIDC binding create / delete | `CreateOIDCBinding`, `DeleteOIDCBinding` | `machine_identity.oidc_bound` / `.oidc_unbound` | fail closed / owed |
| Machine token classify by id | `ClassifyMachineTokenByID` | `machine_identity.token_classified` | fail closed |
| User to machine migration | `MigrateUserToMachine` | `machine_identity.created`, `account.suspended`, `machine_identity.migrated_from_user` | fail closed, one transaction |
| Dynamic-secret config create / classify / enable / disable | `CreateDynamicSecretConfig`, `ClassifyDynamicSecretConfig`, `SetDynamicSecretConfigEnabled` | `dynamic_secret.config_created` (+ `config_insecure_transport`), `.config_classified`, `.config_enabled` / `.config_disabled` | fail closed; disable owed |
| Lease renew | `RenewLease` | `dynamic_lease.renewed` | fail closed; the target is renewed back on refusal |
| Membership invite / transition / failed-activation revert | `inviteMemberWithMode`, `TransitionMembership`, `revertFailedActivation` | `membership.*` | fail closed; to revoked and the revert owed |
| Connect ref-grant create / delete | `CreateConnectRefGrant`, `DeleteConnectRefGrant` | `connect.ref_grant_*` | fail closed; delete owed unless it removes the connector's last grant |
| Connect federated read (LOGIN-OUTAGE-SALVAGE-1) | `ReadFederatedSecret` | `connect.secret_read` | audit before disclosure: a refused row withholds the value (`503 audit_unavailable`) |
| Passkey removal (#5099, AUTH-OUTAGE-DEC-1) | `DeleteWebAuthnCredential` | `webauthn.credential_removed` | owed unless it removes the account's last passkey (WebAuthn off), which stays fail closed |
| Break-glass review, access-review attest, anomaly acknowledge | `ReviewBreakGlass`, `DecideAccessReviewItem`, `AttestAccessReviewGrant` (FIX-AUDIT-OUTAGE-NARROWING-1 G17), `AcknowledgeAnomalyAlert` | `break_glass.reviewed`, `access_review.attested`, `security.anomaly_acknowledged` | fail closed |
| Audit chain re-encoding | `MigrateAuditChainEncoding` | `audit.chain_migrated` | fail closed (migration nested in the transaction) |
| Retention purges | `PurgeExpiredSoftDeletes`, `PurgeExpiredComplianceRecords`, `PruneLoginAttempts` | `data.purged`, `data.retention_purged`, `data.login_attempts_pruned` | fail closed |
| Security posture snapshot | `ReconcileSecurityPostureSnapshot` | `security.posture_*` | events and snapshot in one transaction |

Not changed: `PurgeAuditLogs` (its signed re-anchor, committed with the delete, records
the purge; `TestPurgeAuditLogs_RefusedPurgeRowStillLeavesSignedReAnchor`). The remaining
post-commit discards are listed one per file, with their reason, in
`docs/audit-discard-exempt.d/`.

## #4718 login, session, SSO and setup rows (AUDIT-FAILCLOSED-LOGIN-1)

A login refused because its row could not be written answers `503 audit_unavailable`
(the SSO/SAML callbacks put the same sentence in the redirect fragment; the public
setup-link endpoint answers like a dead link and the link stays usable). The exception
is a login completed by a second factor or a passkey (#5098, AUTH-OUTAGE-DEC-1): the
refusal comes after the factor matched, so it is answered and counted exactly like a
wrong factor (401, same body; `ErrLoginPostVerdict`), and a TOTP step goes back.

| Change | Function | Row(s) | Shape |
|---|---|---|---|
| Failed-login auto lock | `recordFailedLogin` | `account.locked` | owed (the lock always takes effect; same login response either way) |
| Second-factor / passkey login | `VerifyMFALoginPending`, `FinishWebAuthnLoginPending`, `FinishWebAuthnPasswordlessLoginPending` | `mfa.login_verified` (+ `mfa.recovery_used`), `webauthn.login_verified`, `webauthn.passwordless_login` | fail closed with the session (`mintAuditedLoginSession`) |
| SSO login | `CompleteSAML`, `CompleteSSO` | `auth.sso_login` | fail closed with the session |
| SSO JIT provisioning | `provisionSSOUser` | `auth.sso_jit_provisioned` | fail closed with the account and its default role |
| Undelivered session delete | `revokeUndeliveredSession` | `auth.undelivered_session_revoked` | owed |
| Impersonation start / end | `StartImpersonation`, `EndImpersonation` | `impersonation.start` / `.end` | fail closed with the session / owed |
| Setup-link expiry / spend | `expireSetupToken`, `consumeInspectedToken` | `setup_token.expired` / `.consumed` | owed / fail closed |
| Invitation accept | `completeInvitationAccept` | `user.created`, `setup_token.consumed`, `invitation.accepted`, then `invitation.accept_signed_in` with the session | fail closed per step; a refused step is undone like a failed one. The automatic sign-in commits with its row (AUDIT-INVENTORY-REPRO-1, `mintAuditedLoginSession`): a refused row leaves no session and the accept stands (`ErrInvitationAcceptedSignInFailed`) |
| Setup-link password consume (AUDIT-FAILCLOSED-ACCOUNTS-1, ask `4718-setup-consume-split` (a)) | `completePasswordSetup` | `user.credentials_revoked`, then `setup_token.consumed` + `account.setup_completed` | split (INV-CORE-mixed-request-split): every PAT and session ended, owed; then the link spend, password, PAT/session re-sweep and session or MFA challenge, fail closed. A failed second commit leaves only the revocation and is answered like a dead link |
| Setup-link issue (AUDIT-DISCLOSURE-NOV-1; no longer "Remaining" since AUDIT-PWCHANGE-1 re-checked it) | `IssueSetupToken`, `createInvitationWithSetupTokenAtomically` | `setup_token.issued` (with `invitation.created` on the invitation path) | fail closed with the minted token (`auditSetupTokenIssuedOn`): no link is delivered for an unrecorded issue |
| Self-service password change (AUDIT-PWCHANGE-1) | `ChangePassword` (`applyNewPassword`) | `auth.password_changed` | fail closed with the new hash, the restriction clear and the end of the caller's other sessions: a refused row leaves the old password valid and every session alive (REST `503 audit_unavailable`). The reuse denial `auth.password_reuse_refused` and the post-commit history, eviction and PAT tail stay best-effort |

## Secret value reads: the answer of a refused row (FIX-AUDIT-OUTAGE-CONNECT-READ-1)

A secret value read writes its `secret.read` row before the value leaves the server
(audit before disclosure, ADR-112 rule 8). Since G10 of the ADR-112 audit sweep, a
refused row is answered like every other audit refusal, not as an internal error:
REST `503 audit_unavailable` with `Retry-After`, gRPC `Unavailable` with ErrorInfo
reason `audit_unavailable`, message "could not record the read in the audit log; the
value was not returned, retry". The value is withheld either way; only the answer
changed (it was `500 InternalError` / gRPC `Internal`). The federated Connect read
(`ReadFederatedSecret`, G2) is closed separately.

| Read | Function | Row(s) | Shape |
|---|---|---|---|
| Secret value read: `GET /secrets/{id}?include_value=true`, `GET /secrets/value`, gRPC `GetSecretValue` (G10) | `LogSecretReadWithProject` | `secret.read` + access-log `read` | audit before disclosure: a refused row withholds the value (`ErrValueReadUnrecorded` + `ErrMutationAuditUnavailable`, `503 audit_unavailable`) |
| Template render, secret copy (reach the same row) | `RenderSecretTemplate`, `CopySecret` | `secret.read` | as above, through their own handlers' audit-unavailable mapping |

## Offline admin commands and bootstrap (FIX-AUDIT-OUTAGE-ADMIN-CLI-1)

Host-side `keyorix-server admin` commands and the first-boot bootstrap (G6, G7 and G9
of the ADR-112 audit sweep). A grant or a disclosure is refused when its row cannot be
written (ADR-112 Amendment 9 rules 1 and 8): the command exits non-zero with nothing
granted or handed out.

| Change | Function | Row(s) | Shape |
|---|---|---|---|
| Admin recovery (G6) | `performRecoverAdminOpts` → `recordRecoveryAuditEvent` | `admin.recover_admin` | in the reset transaction (as `admin reset-mfa`): a refused row resets nothing and prints no one-time password (`TestPerformRecoverAdmin_AuditOutage_GrantsNothing`) |
| Recovery-key rotation (G7) | `runRecoveryKeyCeremony` / `runRecoveryKeyUnattended` → `storeRecoveryKeyRecord` | `admin.recovery_key.generated` / `admin.recovery_key.rotated` | in the transaction that stores the verifier; a refused row keeps the old key and destroys the new sheet or file (`TestRotateRecoveryKey_AuditOutage_StoresNothing`) |
| Backup (G7) | `runAdminBackup` → `auditAdminAction` | `admin.backup_created` | strict, after the snapshot so the archive never holds its own row; a refused row removes the archive and fails (`TestAdminBackup_AuditOutage_NoArchive`) |
| Checkpoint-key export (G7) | `runExportCheckpointKey` → `runAuditedAdminAction` | `admin.audit_checkpoint_key_exported` | row first, then the 0600 key file; a refused row writes no file (`TestExportCheckpointKey_AuditOutage_WritesNoFile`) |
| Checkpoint export (AUDIT-EXPORT-WRAP-1) | `runExportCheckpoint` → `runAuditedAdminAction` | `admin.audit_checkpoint_exported` | row first, then the 0600 export file (the signed chain head); a refused row writes no file, a taken `--output` is refused before the row (`TestExportCheckpoint_AuditOutage_WritesNoFile`) |
| First-admin bootstrap (G9) | `BootstrapSystem` → `withAuditedMutation` (`logUserCreatedOn`, `logProjectCreatedOn`) | `user.created`, `project.created` | last writes of the bootstrap transaction; a refused row rolls back the admin, catalog, project and marker, the token stays armed, REST `InitSystem` answers 503 (`TestBootstrapSystem_AuditOutage_InitializesNothing`) |
