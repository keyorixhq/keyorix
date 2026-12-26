- **INV-CORE-break-glass-rechecks-membership-under-lock** A break-glass activation never
  commits for a user who is not a member of the project at commit. `grantBreakGlassTx` (the
  normal and the degraded path) asks the membership definition again through the write
  transaction (`isProjectMemberOn(ctx, tx, ...)`, the one caller of `storage.IsProjectMember`),
  after `projectAdminGuardLockKey(projectID)` and the user's row lock are held, and refuses
  with `ErrBreakGlassNotProjectMember` (no activation row, no role grant).
  `RemoveProjectMember` holds the same named lock and the same row lock while it removes the
  member, so either the removal waits and then revokes the grant, or the activation waits and
  the re-check refuses. Membership is not a store parent, so the child-parent registry cannot
  carry this; it lives in core. Why: FABLE-INFOSEC-RACE-1 C11 (decision D-3 (a)):
  `ActivateBreakGlass` checked membership before it took the lock, so a removal that
  committed in between left the removed member holding the emergency role. Guard:
  `TestLivenessRecheck_C11_BreakGlass_vs_RemoveProjectMember`,
  `TestLivenessRecheck_C11_BreakGlass_MemberStillActivates`,
  `TestEveryRoleGrantEntryPointRefusesProjectRoleAtGlobalScope` (the role-scope refusal still
  comes first).
