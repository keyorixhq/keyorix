# ADR-140: Accounts, project membership, invitations and machine identities (as built)

**Status:** Accepted (2026-12-25). Describes the code on main as built. It changes no behaviour.
**Date:** 2026-12-25
**Related:** ADR-030 (machine identity tokens), ADR-042 (personal access tokens), ADR-084 (admin role authority), ADR-091 (machine attribution), ADR-096 (existence rule), ADR-110 (system permissions), ADR-135 (session lifecycle).

## Context

Production code and tests cite ADR-021, ADR-022, ADR-023, ADR-024 and ADR-025 288 times. Those five ADRs are not in this repository. A reader who follows such a citation finds nothing, and two of the rules they described no longer match the code.

This ADR records, in one public place, the rules for the permission model, project membership, machine identities, invitations and access requests, and accounts that the code relies on. Each rule names the code that implements it and the test that pins it. "No test pins this" means a search of the test files found no test for that rule. Where the code differs from the earlier design, the rule below gives the built behaviour and says so under "Corrections".

## Decision

### 1. Permission model (cited as ADR-021)

| Rule | Where | Pinned by |
|---|---|---|
| A role grant has a scope: global `{0,0}`, a project `{P,0}`, or one environment `{P,E}`. A grant authorizes a target when its project is global or equal and its environment is global or equal. A global grant therefore applies in every project. | `internal/core/rules/scope.go`, `AuthorizePrincipal` in `internal/core/authz.go` | `TestAuthorize_GlobalGrantCoversEveryScope` (`internal/core/authz_scoped_test.go`), `FuzzMultiTenantIsolation` (`server/http/multitenant_isolation_fuzz_test.go`) |
| The admin-bypass roles skip the per-permission check only at the scope where they are held. A global `system_admin` therefore needs no project membership to act in a project. A `project_admin` bypasses only inside its own project. | `adminRoleNames` in `internal/core/authz.go`; ADR-084 decides how a role is marked as an admin role | `TestAuthorize_GlobalAdminBypassesScope`, `TestAuthorize_ProjectScopedAdminDoesNotBypassElsewhere` (`internal/core/authz_scoped_test.go`) |
| Built-in roles come in two tiers: `system_*` roles are granted at global scope, `project_*` roles at a project scope. Every grant path checks that the scope fits the role's assignable scope. A project-scoped actor therefore cannot grant a system role. | `internal/core/role_scope_guard.go` | `TestEveryRoleGrantWriteChecksRoleScope` (`internal/core/role_scope_guard_registry_test.go`) |
| An actor can grant a role only if it already holds every permission of that role at the target scope (the grant ceiling). | `requireGranterHoldsRolePermissions` | `TestEveryDirectRoleGrantChecksAuthority` (`server/http/role_grant_authority_guard_test.go`) |
| A new user is given the `system_viewer` baseline role. This is best effort: if that role does not exist, the user is created with no role. On install, bootstrap creates the role before the first admin. A one-time startup pass gave the role to users of installs created before that order was fixed. | `createUser` in `internal/core/users.go`, `internal/core/auth_bootstrap.go`, `internal/core/user_baseline_role_reconcile.go` | `TestBootstrapSystem_AdminHoldsSystemViewerBaseline` (`internal/core/auth_bootstrap_role_seeding_order_test.go`), `TestInviteGlobal_DefaultsSystemViewer` (`internal/core/invitation_global_test.go`) |

### 2. Project membership (cited as ADR-022)

| Rule | Where | Pinned by |
|---|---|---|
| A user is a member of project P if and only if they hold a live role grant scoped to P, directly or through a group that is not deleted. A global grant does not make anyone a member of a project. Every membership-dependent decision reads this one definition. | `internal/core/project_membership_definition.go` | `internal/core/guards/project_membership_definition_guard_test.go` |
| The `project_memberships` table is an onboarding record, not the membership itself. It has five states: invited → identity_verified → provisioned → active, and revoked, which is terminal and reachable from any other state. The project role is granted when a record reaches active and removed when it is revoked. | `internal/core/membership_lifecycle.go` | No test pins the transition table by name. |
| The validation mode is set per install and decides where a new record starts. In `open` mode it starts active. In `allowlist` mode an admin moves it through each state. In `idp` mode a user resolved by the IdP starts at provisioned and anyone else at invited. An empty setting means `allowlist`, on new and existing installs alike. The email domain allowlist is a separate setting (`membership.domain_allowlist`) and does not depend on the mode. While it is empty, which is the default, it restricts no email domain. | `validationMode` in `internal/core/membership_lifecycle.go`, `server/wire_membership.go`, `internal/config/config_membership.go` | `TestInitializeCoreService_MembershipValidationMode` (`server/server_s4_test.go`) checks only that allowlist mode starts |
| `open` mode needs no separate opt-in flag. The insecure-settings registry lists it as `membership.insecure_skip_membership_review`, so it shows up in the posture report. | `internal/config/insecure_settings_registry.go` | No membership-specific test pins this. |
| Every transition writes an audit event: `membership.invited`, `membership.activated`, one per transition verb, and `membership.activation_reverted`. | `logMembershipEventOn` in `internal/core/membership_lifecycle.go` | No test pins this by name. |
| Membership routes need `roles.assign` at the project, and listing records needs `users.read` at the project. A transition is refused for a record from another project. There is no separate override path for system admins: a global admin passes the same project gate. | `server/http/router.go` (project members and memberships routes), `TransitionMembership` | `FuzzMultiTenantIsolation` covers the cross-project refusal; the absence of an override path has no test (structural). |

### 3. Machine identities (cited as ADR-023)

ADR-030 records how machine tokens authenticate, and ADR-091 records how machine actions are attributed. This section records the identity model they build on.

| Rule | Where | Pinned by |
|---|---|---|
| A machine identity belongs to exactly one project. It cannot be created in project 0, and it cannot be granted a role at global scope. | `models.MachineIdentity` in `internal/storage/models/models.go`, `machineInProject` and `AssignMachineRole` in `internal/core/machine_token.go` | `TestCreateMachineIdentity_RejectsZeroProject`, `TestAssignMachineRole_GlobalScopeRejected` (`internal/core/machine_global_scope_invariant_test.go`) |
| A machine identity has no password, no second factor and no interactive login. The model has no such fields, and the login routes accept only users. It is never the subject of an invitation, because invitations address an email. | `models.MachineIdentity`, `internal/core/invitations.go` | No test pins this (structural). |
| States: pending → active or revoked; active ⇄ suspended; any state → revoked; revoked is terminal. Suspending or revoking also revokes the tokens that the identity issued to peers, and evicts them from the auth cache. Re-activation is a grant and fails closed if it cannot be audited. Suspension and revocation always proceed; their audit row is written afterwards. | `machineTransitions` and `TransitionMachineIdentity` in `internal/core/machine_identities.go` | `TestTransitionMachineIdentity_SuspendRevokesIssuedPeerTokens` (`internal/core/machine_identity_suspend_lineage_test.go`) |
| A machine's permissions are resolved from its own role grants on every request, with no admin bypass. A machine's state is re-read on every request. | `AuthorizePrincipal` in `internal/core/authz.go` | `TestAuthorizePrincipal_Machine` (`internal/core/machine_token_test.go`), `TestRequireRole_DeniesMachinePrincipal` (`server/middleware/auth_test.go`), `TestReauthorizeAuditStream_MachineSuspendedDenied` (`server/grpc/services/coverage_s18_test.go`) |
| A machine identity has no human owner. A secret it creates has owner ID 0, and owner ID 0 matches no actor. Otherwise a machine actor, whose user ID is also 0, would own every ownerless secret. | `secretOwnedBy` in `internal/core/permissions.go` | No test pins this by name. |
| A machine can grant a role to another machine only within the grant ceiling, and only if no separation-of-duty conflict results. An agent identity never holds an admin-tier role (ADR-061). | `AssignMachineRole` in `internal/core/machine_token.go` | `internal/core/authz_machine_granter_ceiling_test.go` |

### 4. Invitations and access requests (cited as ADR-024)

| Rule | Where | Pinned by |
|---|---|---|
| A project invitation is created, revoked or resent by any holder of `roles.assign` at that project. A global invitation needs global `users.write`. Every role assignment in an invitation is checked against the role-scope rule before anything is written. | `server/http/router.go` (invitation routes), `requireInvitationGrantScopesValid` in `internal/core/invitations.go` | `TestRevokeInvitation_RejectsOtherProject`, `TestRevokeInvitation_RejectsNonPending` (`internal/core/invitations_test.go`) |
| Accepting an invitation is all or nothing. A global invitation first grants its system role, then each project assignment. If any step fails, including an assignment to a project deleted since the invitation was sent, the acceptance fails and every grant it made is reverted. | `applyInvitationGrants`, `revokeInvitationGrants` in `internal/core/invitations.go` | `TestCompleteInvitationAccept_FailureAtEachStep_UndoesAndSaysWhatHappened` (`internal/core/invitation_accept_failure_steps_test.go`); no test names the deleted-project case. |
| An acceptance that races a revoke leaves no account behind. | same | `TestCompleteInvitationAccept_RaceWithRevoke_RemovesTheNewAccount` (`internal/core/invitation_accept_race_orphan_test.go`), `TestConcurrency_RevokeInvitation_RacesAccept` (`internal/core/concurrency_invitation_revoke_accept_test.go`) |
| At acceptance, a human inviter is checked again. If they are no longer active, the acceptance grants nothing. A machine inviter is not checked as an account; its state is governed by section 3. | `requireInviterActive` in `internal/core/invitations.go` | `TestCompleteInvitationAccept_SuspendedInviterGrantsNothing`, `TestCompleteInvitationAccept_InviterSuspendedAfterPreCheckGrantsNothing` (`internal/core/invitation_accept_suspended_inviter_test.go`), `TestApplyInvitationGrants_MachineInviterIsNotAccountChecked` (`internal/core/invitation_accept_inviter_state_shapes_test.go`) |
| An invitation made by a machine records the acting machine identity. | `internal/core/invitations.go` | `TestInviteToProject_RecordsActingMachineIdentity` (`internal/core/invitations_test.go`) |
| Any signed-in user can request access to a project. A request is never approved automatically. It expires after 7 days. A user can have one pending request per project. Only the requester can withdraw it. A request for a deleted project is refused, both when it is created and when it is approved. | `accessRequestTTL`, `refuseIfProjectAccessPending`, `WithdrawAccessRequest` in `internal/core/invitations.go` | `TestApproveAccessRequest_RejectsExpired`, `TestRequestProjectAccess_RejectsSoftDeletedProject`, `TestApproveAccessRequestWithExpiry_RejectsSoftDeletedProject` (`internal/core/invitations_test.go`), `TestCreateAccessRequest_DuplicatePending_ReturnsConflictNotInternalError` (`server/http/handlers/session_i_access_request_duplicate_test.go`) |
| Requests are listed and resolved by holders of `roles.assign` at the project. Bulk approval and bulk rejection exist, for up to 500 requests per call. Their route needs global `roles.assign`, and the core checks `roles.assign` again in each request's own project, so a global grant does not approve across projects. Each batch writes one audit row, even if every item fails. | `server/http/router.go`, `internal/core/bulk_access_requests.go` | `TestBulkApprove_MachineApproverMissingPermission_RefusedByCeiling` (`internal/core/bulk_access_request_machine_actor_test.go`), `TestBulkApproveAccessRequests_MachineActorMissingPermissions_RefusedByCeiling` (`server/http/handlers/bulk_access_requests_machine_actor_test.go`) |

### 5. Accounts (cited as ADR-025)

| Rule | Where | Pinned by |
|---|---|---|
| States are `active`, `pending_first_login`, `password_reset_required`, `suspended` and `deprovisioned`. An empty stored value means active. `deprovisioned` is set by SCIM/IdP deactivation and kept apart from `suspended`: an IdP reactivation clears only `deprovisioned`, so it never undoes an admin's suspension. | `internal/core/account_state.go` | `TestLoginBlockingTransitions_RevokeEveryCredential` (`internal/core/login_blocking_revoke_family_test.go`) |
| Creating an account directly needs global `users.read` and `users.write`. Among the built-in roles only `admin` and `system_admin` hold `users.write`. The creator must also hold every permission of the `system_viewer` baseline that the new user receives. | `server/http/router.go` (`/users` group), `CreateUserAudited` and `requireBaselineRoleGrantAuthority` in `internal/core/users.go` | `TestUserHandler_CreateUser_Unauthorized` (`server/http/handlers/handlers_s5_test.go`) |
| A restricted account (`pending_first_login`, `password_reset_required`) can sign in, but over HTTP it reaches only `POST /api/v1/auth/change-password` and `GET /api/v1/auth/profile`. Logout and refresh are registered outside this gate. When MFA is required, the enrolment routes open as well. Every other route answers 403. gRPC applies the same confinement. | `setupStepRoutes`, `setupAlwaysAllowedRoutes`, `EnforceAccountSetup` in `server/middleware/auth.go` | `TestEnforceAccountSetup` (`server/middleware/account_setup_test.go`), `TestAuthInterceptor_RestrictedAccountDeniedOverGRPC` (`server/grpc/interceptors/auth_test.go`), `TestAuditService_StreamAuditLogs_RestrictedAccountTerminatesStream_5819` (`server/grpc/services/audit_stream_restricted_account_test.go`) |
| Suspending an account deletes its sessions and personal access tokens and evicts them from the auth cache at once. If a session cannot be deleted, this is reported and the session is still refused. Suspending the last admin is refused. | `SuspendUser`, `setAccountStateInTx` in `internal/core/account_state.go` | `TestSuspendUser_EvictsCachedSessionAndPATImmediately` (`server/http/handlers/auth_cache_invalidation_test.go`), `TestSuspendUser_SessionDeletePersistentFailure_IsReportedAndSessionRefused` (`internal/core/account_state_session_delete_failure_test.go`) |
| Admin transitions are audited as `account.suspended`, `account.reactivated` and `account.password_reset_required`. A transition that widens access fails closed if it cannot be audited. A transition that narrows access always proceeds, and its audit row is written afterwards. | `setAccountStateUnsettled` in `internal/core/account_state.go`, `auditedByDirection` in `internal/core/mutation_audit_tx.go` | `TestRequirePasswordReset_AuditRefused_DirectionFollowsCurrentState` (`internal/core/account_state_direction_audit_test.go`) covers the password-reset transition; no test names the event of each transition. |

### Corrections against the earlier design

The earlier, unpublished design for these areas said the following, and the code does something else. The table above already gives the built behaviour.

1. **Inviter suspended before acceptance.** The design said an accepted invitation grants its roles even if the inviter has left. The code grants nothing if a human inviter is no longer active (section 4).
2. **Bulk approval.** The design said there would be no bulk approval. The code has bulk approval and bulk rejection, and checks the approver in each request's project (section 4).
3. **Default validation mode.** The design kept `open` as the default for existing installs. In the code, an empty setting means `allowlist` everywhere (section 2). That is the mode where a record starts and an admin moves it through each state; by itself it does not restrict email domains.
4. **Open-mode opt-in.** The design called for a separate opt-in flag. The code has none; open mode is flagged as an insecure setting instead (section 2).
5. **Membership override.** The design gave system admins an override that needed a reason. No such path exists (section 2).
6. **Invitation revoke.** The design limited revoking to the inviter or a system admin. The code lets any holder of `roles.assign` in the project revoke (section 4).
7. **Deleted project in an invitation.** The design skipped such an assignment and logged it. The code fails the whole acceptance and reverts it (section 4).
8. **Baseline role.** The design said every user holds `system_viewer`. The code grants it on a best-effort basis (section 1).
9. **Restricted session routes.** The design listed three routes. The code allows two inside the gate, plus logout and refresh outside it (section 5).

## Where code citations should point

The code citations of the five unpublished ADRs map to sections of this ADR as follows (counts of occurrences in `.go` files on 2026-12-25):

| Cited as | Occurrences | Points to |
|---|---|---|
| ADR-021 | 48 | Section 1 |
| ADR-022 | 49 | Section 2 |
| ADR-023 | 39 | Section 3 (and ADR-030 for tokens) |
| ADR-024 | 58 | Section 4 |
| ADR-025 | 94 | Section 5 (and ADR-135 for sessions) |

Re-pointing these comments is a separate code change. Until it lands, a citation of ADR-021..025 is to be read as a citation of the matching section here.

## Consequences

- A reader of the code can find the rule behind every ADR-021..025 citation in the repository.
- The rules without a named test are listed above. They are candidates for conformance rows; this ADR does not add any.
- This ADR records behaviour; it does not decide any change to it.
