# ADR-135: Lifecycle of a session and of an impersonation session

**Status:** Accepted. Decided by Andrei on 2026-12-24. Part A describes the code as built. Part B (D1 to D3) is decided but **not built yet**.
**Date:** 2026-12-24
**Related:** ADR-034 (TOTP), ADR-036 (passkeys), ADR-037 (per-project MFA policy), ADR-030 (machine tokens), `docs/design/jit-offboarding.md` (proposed `sso.session_absolute_ttl`), `server/http/auth_fsm_intended_test.go` (the executable model).

## Context

No ADR described how an interactive session or an impersonation session begins, lives and ends. The rules are spread over `internal/core/auth.go`, `internal/core/impersonation.go`, `internal/core/account.go`, `internal/core/account_state.go`, `internal/core/mfa.go` and `internal/core/webauthn.go`. The intended-state model `server/http/auth_fsm_intended_test.go` says no ADR covers impersonation. This ADR writes down what the code does today, names the test that pins each rule, and records three decisions that change it.

Scope: browser and CLI sessions (`models.Session`). Personal access tokens (PATs) and machine tokens are only mentioned where a session rule touches them.

## Part A: as built

"No test found" means no test pins that rule today.

### A1. Session

| Rule | Where | Pinned by |
|---|---|---|
| A login mints a session: a random token (only its hash is stored), a new family id, and an access window of `session.access_ttl`, default 24h. | `newSessionRow`, `defaultSessionAccessTTL` in `internal/core/auth.go`; `internal/config/config_session.go` | `internal/core/session_ttl_test.go:TestMintSession_DefaultAccessTTL`, `internal/core/session_ttl_test.go:TestMintSession_AccessTTLOnly` |
| The login session and its `auth.login` audit row commit together. If the row cannot be written, no session is issued. | `mintPasswordLogin` and the mint helpers in `internal/core/auth.go` | `internal/core/sso_login_audit_rows_test.go:TestCompleteSSO_LoginRowRefused_NoSession`, `internal/core/login_completion_audit_rows_test.go:TestFinishWebAuthnPasswordlessLogin_AuditRefusalLeavesNoSession` |
| Optional absolute ceiling `session.absolute_ttl`. When it is set, the ceiling is fixed at login and the access window is clamped to it. Today an unset value or `"0"` means no ceiling. | `GetAbsoluteTTL` in `internal/config/config_session.go`; `newSessionRow` | `internal/core/session_ttl_test.go:TestMintSession_WithAbsoluteCeiling`, `internal/core/session_ttl_test.go:TestRefreshSession_NoCeilingRefreshesForever` |
| A refresh rotates the token: new token, the same family, a new access window clamped to the ceiling, and the ceiling carried over. The old token is marked rotated through a compare-and-swap. | `RefreshSession` in `internal/core/auth.go` | `internal/core/session_ttl_test.go:TestRefreshSession_CarriesCeiling`, `internal/core/session_ttl_test.go:TestRefreshSession_ClampsLastWindowToCeiling` |
| Reuse detection: presenting a token that was already rotated, or losing the rotation race, revokes the whole family and audits `auth.session_reuse_detected`. | `handleSessionReuse` in `internal/core/auth.go` | `internal/core/session_ttl_test.go:TestRefreshSession_ReplayOfRotatedTokenDetectedAndFamilyRevoked`, `internal/core/session_ttl_test.go:TestRefreshSession_LosingRotationRaceIsTreatedAsReuse` |
| A refresh is refused, and the session deleted, when the ceiling has passed (a clock stepped backwards does not help) or when the account is inactive or login-blocked. | `RefreshSession` | `internal/core/session_ttl_test.go:TestRefreshSession_RefusedPastCeiling`, `internal/core/session_refresh_clock_regression_test.go:TestRefreshSession_ClockSteppedBackward_PastCeilingStaysRefused`, `internal/core/session_ttl_test.go:TestRefreshSession_RefusedForInactiveOrBlockedAccount` |
| Every request re-checks the session: expired access window, passed ceiling, inactive or login-blocked account. | `ValidateSessionToken` in `internal/core/auth.go` | `internal/core/session_ttl_test.go:TestValidateSessionToken_AbsoluteCeilingEnforcedAtBoundary`, `internal/core/account_state_test.go:TestValidateSessionToken_RejectsBlockedOrInactive` |
| Setup-only session: a login that still owes both a password change and an MFA enrolment gets a session capped at 15 minutes that only reaches the setup routes. A refresh keeps it setup-only. When setup is complete, every session of the user ends (`auth.account_setup_completed`). | `capSetupSession`, `SetupSessionTTL`, `needsSetupSession`, `EndSetupSessionIfComplete` in `internal/core/auth.go` and `internal/core/account_setup.go` | `server/http/account_setup_session_ttl_test.go:TestAccountSetup_SetupSessionIsShortLived`, `server/grpc/setup_session_gate_test.go:TestEveryGRPCMethod_RefusesSetupOnlySession` |
| At most 25 sessions per user. The oldest are removed (best effort). | `maxSessionsPerUser`, `EnforceSessionLimit` in `internal/core/auth.go` | Storage removal of the oldest: `internal/storage/store/session_limit_test.go:TestEnforceSessionLimit`. The core wiring (limit 25, called at login): no test found. |

What ends a session:

| Event | Effect | Pinned by |
|---|---|---|
| Logout | Deletes the presented session only. MFA step-up grants are not touched (see D3). | `server/http/handlers/handlers_s8_test.go:TestLogout_HappyPath_S8`, `server/http/handlers/auth_logout_error_split_test.go:TestLogout_StorageFailure_Returns500NotSilent401` |
| Own revoke (`RevokeOwnSession`) | Deletes one of the caller's own sessions. Another user's session reads as not found. `session.revoked` is audited. Step-up grants are not touched (see D3). | `internal/core/account_test.go:TestRevokeOwnSession`, `internal/core/core_s2_test.go:TestRevokeOwnSession_WrongOwner` |
| Admin revoke (`RevokeUserSessions`) | Deletes every session of the user, including impersonation sessions the user started. Limited by the admin-rank ceiling. `account.sessions_revoked` is audited. | `internal/core/account_sessions_test.go:TestRevokeUserSessions_EvictsImpersonationSessionsStarted`, `internal/core/survivor_fuzz_regression_test.go:TestRevokeUserSessions_LowerRankActorCannotRevokeAdminSessions` |
| Password change | Keeps the caller's current session and deletes the others in the same transaction as the new hash. Then it revokes all PATs. If the current session cannot be resolved, every session ends and `auth.keep_session_lookup_failed` is audited. | `internal/core/password_change_session_revoke_fail_closed_test.go:TestChangePassword_SessionPurgeFails_ChangeRefusedOtherSessionCannotSurvive`, `internal/core/keep_session_lookup_fail_closed_test.go:TestChangePassword_KeepSessionLookupFailure_WidensAndAudits` |
| TOTP turned on or off | Keeps the caller's current session. Deletes the other sessions and every step-up grant in the same transaction. | `internal/core/mfa_session_preserved_test.go:TestActivateMFA_KeepsTheCallingSessionButPurgesOthers`, `internal/core/mfa_session_preserved_test.go:TestDisableMFA_KeepsTheCallingSessionButPurgesOthers`, `internal/core/mfa_factor_change_purge_fail_closed_test.go:TestMFAFactorChange_StepUpGrantsEnded` |
| First passkey registered, last passkey removed | Deletes **every** session, the current one included, and every step-up grant, in the same transaction. A second passkey does not end sessions. | `internal/core/webauthn_factor_change_purge_fail_closed_test.go:TestFinishWebAuthnRegistration_SessionPurgeFails_RegistrationRefusedOldSessionCannotSurvive`, `internal/core/webauthn_factor_change_purge_fail_closed_test.go:TestDeleteWebAuthnCredential_LastOne_SessionPurgeFails_RemovalRefusedOldSessionCannotSurvive`, `internal/core/webauthn_spec_vectors_test.go:TestFinishWebAuthnRegistration_SecondPasskeyDoesNotRepurgeSessions` |
| Account moves to a login-blocked state | Deletes every session (also the impersonation sessions the user started), PATs and step-up grants. See A4. | `internal/core/account_state_session_delete_failure_test.go:TestSuspendUser_SessionDeleteTransientFault_IsRetriedAndDeleted`, `server/http/handlers/auth_cache_invalidation_test.go:TestSuspendUser_EvictsCachedSessionAndPATImmediately` |
| Access window or ceiling passes | Refused on the next request. | See A1 above. |

### A2. Impersonation session

| Rule | Where | Pinned by |
|---|---|---|
| A separate session for the target user, marked with the admin's id and start time. Lifetime 1 hour, no family, no ceiling, no second-factor stamp. | `StartImpersonation`, `impersonationSessionTTL` in `internal/core/impersonation.go` | 1 hour: no test found. Start: `internal/core/impersonation_test.go:TestStartImpersonation_Success` |
| The session and its `impersonation.start` audit row commit together. | `StartImpersonation` | `internal/core/impersonation_test.go:TestStartImpersonation_Success` |
| No refresh. | `RefreshSession` | `internal/core/session_ttl_test.go:TestRefreshSession_RefusesImpersonationSession` |
| Refused for a restricted PAT and for any credential that is not an interactive session. Refused for oneself. Every refusal is audited `impersonation.start_failed`. | `StartImpersonation` | `internal/core/impersonation_test.go:TestStartImpersonation_RejectsRestrictedPAT`, `internal/core/impersonation_test.go:TestStartImpersonation_RejectsNonSessionAuth`, `internal/core/impersonation_test.go:TestStartImpersonation_RejectsSelf` |
| No nesting: starting from an impersonation session is refused (403). | `server/http/handlers/admin_impersonation.go` | `server/http/handlers/handlers_s8_test.go:TestImpersonationStart_ImpersonationWhileImpersonating_S8`, `server/http/handlers/handlers_s22_test.go:TestImpersonationStart_NestedImpersonation_S22` |
| The target must be active and not login-blocked. The admin-rank ceiling applies (no target of higher admin rank). | `StartImpersonation` | `internal/core/impersonation_test.go:TestStartImpersonation_RejectsInactiveTarget`, `internal/core/impersonation_test.go:TestStartImpersonation_RejectsAdminTargetForNonAdminCaller` |
| Every request re-authorises the admin: it is refused when the admin is inactive, login-blocked or restricted (`password_reset_required`, `pending_first_login`), or has lost the impersonate permission. | `ReauthorizeImpersonation`, called from `ValidateSessionToken` | `internal/core/impersonation_admin_account_state_test.go:TestReauthorizeImpersonation_AdminAccountState`, `internal/core/impersonation_test.go:TestReauthorizeImpersonation_RevokedImpersonatePermission`, `internal/core/account_state_test.go:TestValidateSessionToken_RejectsWhenImpersonatorBlocked` |
| Admin becomes login-blocked: the impersonation session row is deleted (the delete matches sessions the admin started). Admin becomes restricted: the row stays but is refused on every request. | `setAccountStateInTx` in `internal/core/account_state.go`; `ReauthorizeImpersonation` | `internal/core/impersonation_admin_account_state_test.go:TestReauthorizeImpersonation_AdminAccountState` (refusal). Row deletion: `internal/core/account_sessions_test.go:TestRevokeUserSessions_EvictsImpersonationSessionsStarted` covers the same delete through admin revoke. |
| Target becomes login-blocked: the row is deleted with the target's sessions and refused on validation. Target becomes restricted: the row stays and the setup gate confines it to the setup routes (403); it is never treated as a setup-only session. | `setAccountStateInTx`; `EnforceAccountSetup` in `server/middleware/auth.go` | `internal/core/account_state_test.go:TestValidateSessionToken_RejectsBlockedOrInactive`, `server/middleware/account_setup_test.go:TestEnforceAccountSetup` ("impersonation session keeps the plain 403 confinement") |
| An impersonation session cannot change factors, step up or create tokens (`BlockWhenImpersonating` on those routes). Over gRPC, the credential-minting RPCs (`IssueMachineToken`, `ActivateBreakGlass`) are refused the same way. | `server/http/router.go`; `blockedUnderImpersonation` and `credentialMintingMethods` in `server/grpc/interceptors/auth.go` | `server/http/auth_fsm_intended_test.go`; `server/grpc/interceptors/auth_test.go:TestBlockedUnderImpersonation`, `server/grpc/interceptors/auth_test.go:TestAuthInterceptor_BlocksMachineTokenIssuanceWhileImpersonating`, `server/grpc/interceptors/interceptors_s22_test.go:TestStreamAuthInterceptor_S22_BlocksImpersonatedCredentialMinting` |
| End: deletes the session; `impersonation.end` (duration, action count) is audited. The HTTP end also restores the admin's stashed session cookie, only if that session is still valid and belongs to the same admin who started the impersonation; otherwise it clears the cookies and the admin signs in again. | `EndImpersonation`; `End` in `server/http/handlers/admin_impersonation.go` | `internal/core/impersonation_test.go:TestEndImpersonation_LogsDurationAndActionCount`; `server/http/handlers/handlers_s11_test.go:TestImpersonationEnd_HappyPath_RestoredAdminSession_S11`, `server/http/handlers/handlers_s11_test.go:TestImpersonationEnd_MismatchedAdminCookie_NotRestored_S11` |

### A3. Second-factor stamp (`Session.SecondFactor`)

- Set by a login that verified a second factor: TOTP or recovery code at the second login step, and passkey at the second step or passwordless (`mintAuditedSecondFactorSession`). The passkey logins also issue a restricted-secret-read step-up grant.
- Not set by a password-only login, an SSO login or an impersonation session.
- A refresh keeps the stamp.
- The per-project MFA gate admits a session-authenticated caller only if the session is stamped (`ProjectMFAVerdict` in `server/middleware/auth.go`, `enforceProjectMFA` in `server/grpc/services/conversions.go`). So an SSO session is always refused in an MFA-required project today, whatever factors the account holds.
- Turning TOTP on or off ends the other sessions. The current session stays and keeps its stamp as it was. The first or last passkey ends the current session too (A1).
- Pinned by: `internal/core/session_second_factor_f037_test.go:TestSessionSecondFactor_StampedOnlyBySecondFactorLogin`, `server/middleware/project_mfa_session_factor_test.go:TestProjectMFABlocked_EnrolledAccountWithoutSessionSecondFactor`, `server/grpc/services/project_mfa_session_factor_test.go:TestEnforceProjectMFA_EnrolledAccountWithoutSessionSecondFactor`. That the current session keeps its stamp after TOTP is disabled: no test found.

### A4. Account states

| State | Login | Way back |
|---|---|---|
| `active` | allowed | n/a |
| `pending_first_login` | restricted: only the setup routes | finish setup (password change and, if owed, MFA enrolment) |
| `password_reset_required` | restricted: only the setup routes | change the password (`clearRestrictionOnPasswordChange`) |
| `suspended` | blocked | `ReactivateUser` by an admin (SCIM reactivation does not clear it) |
| `deprovisioned` | blocked | `ReactivateUser`, or SCIM `active=true` |
| blank or unknown | blocked (fails closed) | an admin sets a valid state |

- Entering a blocked state deletes sessions, PATs and step-up grants. Entering a restricted state deletes nothing; the existing sessions are restricted. Leaving a blocked state sweeps whatever credentials are still left, and refuses the change if the sweep fails.
- The second login step and the setup-link consume re-check the state.
- Pinned by: `internal/core/account_state_test.go:TestAccountState_UnrecognizedValueFailsClosed`, `internal/core/account_state_test.go:TestAccountLoginBlocked_FailsClosedOnBlankAndWhitespace`, `internal/core/account_state_test.go:TestAdminAccountTransitions`, `internal/core/account_state_test.go:TestLogin_BlocksSuspended`, `internal/core/account_state_test.go:TestChangePassword_ClearsRestriction`, `internal/core/reactivation_credential_sweep_test.go:TestReactivateUser_SweepFails_ReactivationRefused`, `internal/core/mfa_test.go:TestVerifyMFALogin_RejectsSuspendedAccount`, `internal/core/setup_consume_test.go` ("rejects a suspended account").

### A5. The executable model

`server/http/auth_fsm_intended_test.go` is the executable model of this lifecycle. It must match this ADR. A change to either one updates the other in the same PR.

## Part B: decisions (not built yet)

### D1. Absolute session lifetime on by default

Decision:
- An unset `session.absolute_ttl` means **12h**. `"0"` stays the explicit "no ceiling". Any other valid duration works as today.
- The ceiling is fixed at login for every interactive session: password, second factor, passkey, SSO, and setup-only (whose 15-minute cap is shorter anyway). A refresh carries it over and never extends it.
- A session stored before the upgrade without a ceiling gets one at its first refresh: the time its row was written plus the configured ceiling. A refresh writes a new row (`RotateSession` inserts it), so this is the time of the last refresh, or of the login if the session was never refreshed. If that time has passed, the refresh is refused like any session past its ceiling.
- Impersonation sessions keep their own 1 hour with no refresh. PATs and machine tokens are not affected.
- With the default 24h access window, the 12h ceiling ends a default session at 12h. Installs that want longer sessions set a larger `absolute_ttl` or `"0"`.

Why: without a ceiling, a session token that falls into the wrong hands can be refreshed for ever. A default that is off protects only the installs whose operators know to set it.

Relation to `docs/design/jit-offboarding.md`: the per-provider `sso.session_absolute_ttl` stays a proposal. The install-wide default now covers SSO sessions as well. If that key is built later, it is an SSO-only override; this ADR does not decide its semantics.

Rejected:
- Keep it off and warn at startup. A warning does not stop an endless session.
- 24h or 30d defaults. 12h covers a working day and still bounds the exposure.
- Apply it to PATs. They have their own expiry model.

### D2. SSO users confirm a Keyorix-held second factor for the current session

Decision:
- A user who signed in through SSO can confirm a second factor that is enrolled in Keyorix. A successful confirmation stamps `SecondFactor` on the **current session only**, so MFA-required projects admit that session.
- Factors that count: TOTP and passkey. A recovery code does **not** stamp: it is a recovery path for a lost device, and spending one to enter a project would drain the set. A recovery code keeps what it does today.
- Only the session that made the confirming request is stamped, in the same transaction as the audit row. The stamp lasts for that session's life, including refreshes (A3), within the D1 ceiling.
- Lockout: a wrong code or a failed passkey assertion counts against the same per-account budget as the login second factor. A locked account is refused before the factor is checked.
- A confirming TOTP code is consumed as in the login second step (the accepted time step is recorded), so one code cannot be used twice. Decided, not built.
- Audit: a new event `auth.session_second_factor_confirmed` (user, session id, factor type) is written fail-closed. If it cannot be written, there is no stamp.
- An impersonation session can never be stamped. The routes already refuse impersonation; the core refuses it as well. A setup-only session cannot be stamped either.
- A user with no enrolled factor gets a clear refusal that says to enrol a factor in account settings first. Enrolling does not stamp the session; the user confirms afterwards. The project MFA refusal for an unstamped SSO session names the confirm action.

Why: today an SSO user can never enter an MFA-required project, even with TOTP or a passkey enrolled in Keyorix. A check against a factor Keyorix verifies itself, bound to one session, closes that gap without trusting outside claims.

Deferred: trusting MFA done at the identity provider (for example its `amr`/`acr` claims). If built, it is a separate per-provider setting, off by default. Reopen it when a customer needs it, or when a supported provider delivers a claim Keyorix can verify.

Rejected:
- Stamp every session of the user. The confirmation proves possession for one session, not for the others.
- Count recovery codes. See above.
- Trust identity-provider MFA by default. Keyorix cannot verify it and the claims differ between providers.

### D3. Logout ends the restricted-read confirmation

Decision:
- Logout and own-session revoke delete **all** MFA step-up grants of the user (restricted-secret-read and reauth). This runs in the same transaction as the session delete.
- This also applies when the user has other live sessions: those sessions must confirm the factor again before reading restricted secrets.
- If the transaction fails, nothing is deleted and the caller gets the existing storage-failure answer, so the user can retry. The audit rows for logout and `session.revoked` record that the grants were ended.

Why the fail-closed reading: a grant is held per user, not per session, so the code cannot tell which session earned it. Keeping it would leave a 15-minute window, after the user believes they signed out, in which any of their other sessions reads restricted secrets without a factor. The cost is one more factor check in the other sessions.

Rejected:
- Delete only when it was the last session. This keeps the window open exactly when a second session may be the unwanted one.
- Bind grants to a session now. That needs a schema change. It can replace this rule later, once grants carry a session id.

## Consequences

- D1 changes the default for upgraded installs. The changelog entry for the implementing PR must carry the upgrade note (`"0"` restores the old behaviour).
- On current main these places still say that an unset `session.absolute_ttl` means no ceiling, and the D1 implementation changes them (open PR #6039 does): the validator message (line 40) and `GetAbsoluteTTL` in `internal/config/config_session.go`; check P09 in `scripts/fuzzing/configspace/posture.go` (line 58); the startup warning in `server/admin/posture_hardening_warnings.go` (line 76); the settings view in `server/http/handlers/settings.go` (line 137).
- D2 adds one audit event and the first path that changes the stamp of a live session; its tests must show the stamp lands on the calling session only.
- D3 means a user who signs out in one tab must confirm again in another before reading restricted secrets.
- Not decided here: whether admin revoke (`RevokeUserSessions`) should end step-up grants too, and whether disabling TOTP should clear the current session's stamp.
- `server/http/auth_fsm_intended_test.go` should cite this ADR as its source when it is next changed.
