- **INV-CORE-sso-account-no-local-login** An account whose `external_id` is in
  the `sso:` scheme (written by JIT provisioning and by the verified-email
  claim of a native account in `resolveSSOUser`) has no local login path
  unless it holds a global administrator role (direct or group-inherited,
  `targetHasGlobalAdminRole`). Every local completion refuses it:
  `VerifyPasswordCredentials` (password), `VerifyMFACredentials` (TOTP and
  recovery codes), `FinishWebAuthnLoginPending` (passkey as a second factor)
  and `checkPasswordlessAccountState` (passwordless passkey). The refusal
  carries `ErrLocalLoginSSOManaged`, reads "invalid credentials", and a right
  password is counted toward the lockout like a wrong one, so it is no
  credential oracle. When the admin check cannot be decided the path fails
  closed with its own no-verdict class (`ErrLoginNotEvaluated`,
  `ErrMFAVerificationStorageFailure`, `ErrWebAuthnLoginNotEvaluated`,
  `ErrLoginPostVerdict`). Why: the IdP is the account's authority; disabling
  the user there must end their sign-in, and a local password, TOTP or
  passkey left over from before the claim (or enrolled during an SSO session)
  outlived it (docs/design/jit-offboarding.md §1, §4(d), decision NA-3 b).
  An administrator's `UnlinkUserSSO` keeps the account in the scheme (the
  `sso::unlinked:<id>` marker), so unlinking never restores local login or
  opens `ReissueOneTimePassword` (`TestUnlinkUserSSO_AccountStaysOffLocalPaths`).
  Global administrators keep local sign-in as the break-glass for an IdP
  outage and are listed at startup and by `admin validate --posture`
  (`ListSSOAdminsWithLocalLogin`). Not covered: SCIM accounts (bare
  `externalId`; deactivated by SCIM itself), sessions and PATs already
  issued (SCIM-7, F1/F2 of the design note).
  Guard: `internal/core` `TestSSOClaimedAccount_EveryLocalLoginPathRefused`
  (red on main for all four paths), `TestSSOLocalLogin_GlobalAdminKeepsEveryPath`,
  `TestSSOLocalLogin_RightPasswordCountsLikeWrong`,
  `TestSSOLocalLogin_AdminCheckFailureFailsClosed`.
