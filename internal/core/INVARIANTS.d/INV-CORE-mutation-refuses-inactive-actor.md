- **INV-CORE-mutation-refuses-inactive-actor** A mutating core entry point that takes the acting
  user's ID refuses a human actor whose account is not active (suspended, deprovisioned,
  `IsActive` false, unrecognized state: `userStillActiveForGrant`'s rule) before it acts, through
  the one helper `requireActorActive` (typed `ErrPermissionDenied`; a failed account read fails
  closed as a storage read fault, typed `ErrStorageReadUnavailable`, which a transport answers
  503). Machine actors (ctx-tagged, an `actorIsMachine`/`actorKind` flag, or UserID 0) and the
  actorID-0 system pseudo-actor are not checked: they have no user account. A consequence:
  invitation acceptance refuses an inactive human inviter (`requireInviterActive`, before the
  account is created and again in `applyInvitationGrants`), so a suspended inviter's pending
  invitation, project-scoped or global, no longer grants. The exported `InviteMember` check is
  not reached at accept time, which calls `inviteMemberWithMode` directly (#4507; guards
  `TestCompleteInvitationAccept_SuspendedInviterGrantsNothing`,
  `TestCompleteInvitationAccept_SuspendedInviterGlobalAssignmentsGrantNothing` (a global invite
  with assignments and no system role), `TestApplyInvitationGrants_SuspendedInviterGrantsNothing`
  (the re-check on its own) and `TestApplyInvitationGrants_MachineInviterIsNotAccountChecked`).
  The accept is not an authzdiff-bound op (the setup link is unauthenticated, so there is no
  principal to sweep), so `TestCoreRefusesSuspendedActor` below does not cover it. Why: #4159
  (authzdiff known-02: core granted roles, members, invitations, approvals, machine tokens,
  shares and secret mutations to a suspended actor the transports refuse at authentication).
  Guard: `server/authzdiff/core_suspended_actor_test.go` (`TestCoreRefusesSuspendedActor`: every
  bound core-enforced op as two suspended principals, project_admin@A and the fixture global
  admin/secret owner, failing any op with no checked case) and
  `internal/core/actor_active_entrypoints_test.go` (`TestSuspendedActorRefusedAtEntryPoints`,
  the share, role, group, user, invitation, OIDC-binding and restore entry points, refused
  before any other storage call).
  The per-secret read entry point `GetSecretForRead` (and `GetSecretForValueRead`, which delegates)
  makes the same refusal (#4336, Andrei's option 2): it calls `requireActorActive` first, except
  when the request's transport gate already allowed this read (`gateAllowedRead`, the
  OPT-READPATH-2 memo: that request was authenticated by the transport), so the hot read path
  pays no extra statement. Guard: `TestGetSecretForRead_RefusesInactiveActor`.
  `ApproveRiskException`, `RevokeBreakGlass` and `CloseAccessReviewCampaign` make the same
  refusal (#4546). Their core makes no permission decision (the transports gate them), so their
  authzdiff bindings set `coreGateExcluded` and only `TestCoreRefusesSuspendedActor` reads their
  core leg. Guard: `TestSuspendedActorRefused_4546` and `TestActorReadFaultRefused_4546`.
  **Not covered**: `CreateSecret`, which takes no acting-user
  ID (only the new secret's `OwnerID` and a `CreatedBy` name) and makes no authorization decision
  in core; `GrantSecretACL`, which makes no authorization decision in core either (the
  transports authorize the grant; authzdiff matrix `core_refusal: none`); and entry points the harness does not bind (a new mutating entry point must call
  `requireActorActive` itself; no static guard enforces that).
