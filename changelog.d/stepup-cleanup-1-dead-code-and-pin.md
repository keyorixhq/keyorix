### Internal
- **Removed the unread `HasActiveMFAStepup` storage method.** No production code read the per-user MFA step-up token (the restricted-secret gate reads step-up grants); the token is still written and its table is unchanged.
- **Pinned that an admin session revoke leaves step-up grants.** `TestAdminRevokeUserSessions_DoesNotEndStepUpGrants_UndecidedADR135` records today's behaviour of `RevokeUserSessions` (ADR-135 has not decided it), so a later change cannot flip it silently.
