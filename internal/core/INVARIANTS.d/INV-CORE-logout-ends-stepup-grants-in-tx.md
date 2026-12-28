- **INV-CORE-logout-ends-stepup-grants-in-tx** A logout (`Logout`), an own session
  revoke (`RevokeOwnSession`) and an admin force-logout (`RevokeUserSessions`) delete every MFA step-up grant of the user, restricted-secret
  read and reauth alike, in the SAME transaction as the session delete, also when another
  session of the user is still live (ADR-135 D3): the user, or a PAT of the user, reads a
  restricted secret again only after a new step-up, while the other session stays signed in.
  The first two go through `endSessionAndStepUpGrantsInTx`, the force-logout through
  `endAllSessionsAndStepUpGrantsInTx` (FABLE-INFOSEC-RACE-1 D-4 (a), gap G-4); either delete failing rolls the other back,
  so the caller answers its storage failure (500, not the 401 of a gone session) and never
  leaves a session ended with a grant still live. Guard: the red/green tests
  `TestLogout_EndsStepUpGrants_PATReadOfRestrictedSecretRefused`,
  `TestLogout_OtherLiveSession_KeptButMustConfirmAgain`,
  `TestRevokeOwnSession_EndsStepUpGrants_OtherSessionMustConfirmAgain`,
  `TestLogout_GrantDeleteFails_SessionKept`, `TestRevokeOwnSession_GrantDeleteFails_SessionKept`,
  `TestRevokeUserSessions_EndsStepUpGrants_PATReadOfRestrictedSecretRefused`,
  `TestRevokeUserSessions_GrantDeleteFails_SessionsKept`
  (`logout_ends_stepup_grants_test.go`, SQLite and PostgreSQL),
  `TestAdminRevokeUserSessions_EndsStepUpGrants`; class guard
  `TestLogoutPaths_EndStepUpGrantsInTheirTransaction` (`internal/core/guards`). A grant
  written by a step-up still in flight when the session ends is the insert side:
  INV-CORE-stepup-grant-needs-live-session.
