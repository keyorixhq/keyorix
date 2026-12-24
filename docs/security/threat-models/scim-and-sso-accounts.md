# Threat Model: SCIM provisioning and SSO-managed accounts

> Part of [`docs/security/threat-models/`](README.md). Narrows
> [`../threat-model.md`](../threat-model.md) to accounts whose lifecycle an
> identity provider drives: the SCIM 2.0 endpoints (`/scim/v2`, static
> bearer token), SSO login that links or JIT-provisions an account (OIDC and
> SAML), IdP group / role reconciliation at login, and the install's
> last-administrator posture when the administrator is SSO-managed. How an
> SSO assertion itself is verified is AUTH-4 / AUTH-5 in
> [authentication.md](authentication.md); this document starts after it.
>
> Evidence cells name a function or file and the test that proves it. A
> mitigation with no proving test on `main` is written as a **GAP**.
> `TestThreatModelEvidence_CitedFilesAndTestsExist` (`internal/threatmodelcheck`)
> checks that every cited path and `Test` function exists; it does not
> check that the test proves the mitigation.

## 1. System context

```mermaid
flowchart TB
    IDP["Identity provider\n(Okta, Entra, ...)"]
    OP["Operator\nsupplies scim.token / KEYORIX_SCIM_TOKEN"]

    subgraph SCIM["SCIM 2.0  /scim/v2"]
        TOK["SCIMToken middleware\nconstant-time compare,\nper-IP failure throttle,\nempty token denies all"]
        OWN["scimManaged / scimManagedMember\n(external_id != '')"]
        OPS["Provision / Update / Deprovision / Groups"]
    end

    subgraph SSO["SSO login"]
        RES["resolveSSOUser\nscoped external_id, then VERIFIED-email\nfallback; claims never-federated account"]
        REC["Group + role reconcile\n(additions: no admin-conferring group/role;\nremovals: last-admin guard, failure refuses login)"]
    end

    GUARD["Last-admin guards\n(lastAdminGuardLockKey + accountStateMu)"]
    CRED["Sessions + PATs of the user"]
    REC2["keyorix-server admin recover-admin\n(host access + recovery key)"]

    OP --> TOK
    IDP -->|bearer token| TOK --> OWN --> OPS
    IDP -->|signed assertion / id_token| RES --> REC
    OPS --> GUARD
    REC --> GUARD
    OPS -->|deprovision| CRED
    GUARD -. stranded admin .-> REC2
```

## 2. Trust boundaries

| Boundary | What crosses it | Enforcement |
|---|---|---|
| IdP / operator → SCIM endpoints | A provisioning credential that creates, edits and removes accounts | One operator-supplied static bearer token (no per-request identity); constant-time compare; per-IP throttle; boot-time length check |
| SCIM token → account | A target numeric id taken from the URL path | `scimManaged` ownership check (fresh, lock-guarded read), checked before any collision probe; last-admin guard |
| IdP → local role / group state | Group names and role mappings asserted at each login | Additions may not confer admin; removals go through the last-admin guards; any failed step refuses the login |
| SSO identity → existing account | An email address asserted by an IdP | Verified email only (SAML needs the provider's `TrustAssertedEmail`); an account already bound to another provider is refused |
| Install ↔ its last administrator | Deactivation by SCIM or by an IdP revocation | Last-admin guard; offline `recover-admin` as the documented way back |

## 3. Threat table

| ID | STRIDE | Description | Mitigation | Evidence link | Residual risk / GAP |
|---|---|---|---|---|---|
| SCIM-1 | Spoofing | The SCIM bearer token is guessed or brute-forced. | `SCIMToken` compares in constant time, answers 429 with `Retry-After` after repeated failures from one source IP (the same limiter as the session / PAT / machine-token path), and denies every request when no token is configured. At boot a non-empty token shorter than 20 bytes stops the server. | `server/middleware/scim.go` `SCIMToken`; `TestSCIMToken`; `TestSCIMToken_EmptyConfigDeniesAll`; `TestSCIMToken_ThrottlesRepeatedFailures`; `TestValidateSCIMTokenStrength`; `TestStartHTTPServer_S27_SCIMWeakToken` | **GAP #3397 (design decision, not changed here).** The strength check is length-only: `aaaaaaaaaaaaaaaaaaaa`, `12345678901234567890` and `changeme-changeme-ch` pass at boot, and `len` counts bytes. The token is operator-supplied (PATs and machine tokens are server-generated). The throttle is per source IP and in memory per replica (see [rate-limits-and-lockout.md](rate-limits-and-lockout.md)), so a distributed guesser is limited only by the token's real entropy. |
| SCIM-2 | Elevation of privilege | A leaked SCIM token is used to create accounts or to reach beyond the accounts SCIM provisioned (a native admin's email rewritten, then claimed through SSO email fallback; native account data read). | Create is bound to the install's email domain allowlist. Update, deprovision, get and list act only on accounts SCIM owns (`scimOwned`: a stored `externalId` that is not in the `sso:` scheme the SSO sign-in path writes; #3493); the ownership check runs before the email-collision probe so a native id is indistinguishable from a missing one, and again on the fresh locked read inside the transaction. Group create / replace / patch and the `userName` filter use the same rule; group create / replace / patch add only such accounts, and never add a member to a group that confers admin. Groups carry their own marker (`groups.scim_managed`, set only by `POST /scim/v2/Groups`): get, rename, member changes and delete on any other group answer exactly like a missing id and change nothing, and the list neither shows nor counts it; removals and reads inside a SCIM group still touch only SCIM-managed members. | `internal/core/scim.go` `ProvisionSCIMUser`; `TestProvisionSCIMUser_RejectsDisallowedDomain`; `TestSCIM_CannotRewriteNativeAdminEmail`; `TestUpdateSCIMUser_OwnershipCheckedBeforeEmailCollision`; `TestSCIM_GetUserRefusesNativeAccount`; `TestSCIM_ListFilterDoesNotLeakNativeAccount`; `TestListSCIMUsersPage_ExcludesNonSCIMManaged`; `TestSCIMEntryPoints_SSOClaimedAccountIsNotSCIMManaged`; `TestProvisionSCIMUser_RejectsReservedSSOExternalID`; `TestProvisionSCIMGroup_RefusesNonSCIMManagedMember`; `TestPatchSCIMGroup_RefusesAddingMemberToAdminGroup`; `TestSCIM_GroupOwnershipMatrix`; `TestSCIM_OwnershipMatrix`; `TestGroupSCIMManaged_UpgradeLeavesEveryGroupNative` | **Fixed in #3493 (merged 2026-10-20).** Was GAP #3418: ownership was `ExternalID != ""`, but a native account that signs in through SSO by verified email is claimed with `external_id = sso:<provider>:<sub>` (`resolveSSOUser`), so a SCIM token holder could read, edit, deactivate and soft-delete it, native administrators included, and add it to non-admin groups. #3493 makes `sso:`-scheme external IDs never SCIM-owned at every SCIM entry point (`scimOwned`) and refuses an `externalId` in that scheme on create (`ProvisionSCIMUser`, which would otherwise mint an account SCIM could never deactivate again); `TestSCIMEntryPoints_SSOClaimedAccountIsNotSCIMManaged` drives get, update, deprovision and group membership over an SSO-claimed native admin and non-admin. **Consequence, decided 2026-10-20 (option A): an account the IdP JIT-provisions through SSO carries the same scheme (`provisionSSOUser` writes `ssoExternalID`), so SCIM does not manage it either. See SCIM-7.** Narrow exception (NA-1, 2026-12-08): with `sso.providers[].scim_offboarding` on, SCIM may deactivate or delete that provider's `sso:` accounts and see them by id or `userName` filter (`scimMayOffboard`), nothing else: email, displayName, reactivation and group membership stay refused (`TestSCIMOffboarding_KeyOnStillRefusesEveryOtherChange`, `TestSCIMOffboarding_OnlyTheOptedInProvider`). **Groups (#5370, #5363), 2026-12-14:** until schema epoch 14 a SCIM token could rename or delete any group, native administrators' groups included, and list and read every native group. Now SCIM acts only on groups it created; the upgrade leaves every existing group native (no audit-log heuristic: ambiguous means native), and an operator adopts a group for the IdP by hand (`docs/upgrading.d/scim-manages-only-its-groups.md`). Residual: a SCIM create or rename to a native group's name answers 409, which tells the token holder the name is taken; replicas below epoch 14 during a rolling upgrade still act on native groups. |
| SCIM-3 | Elevation of privilege | **Deprovision.** An IdP offboard leaves the user with a working session or PAT, or a restore hands credentials back. | `DeprovisionSCIMUser` (SCIM `DELETE`) in one transaction: marks the account deprovisioned (never downgrading an admin suspension), deletes all sessions, revokes every PAT (#2855), soft-deletes the user; the auth cache is evicted after commit and step-up grants purged. A restore plus reactivation does not bring the PATs back. | `internal/core/scim.go` `DeprovisionSCIMUser`; `TestDeprovisionSCIMUser_RevokesSessionAndPAT`; `TestDeprovisionSCIMUser_RestoreDoesNotHandBackPATs`; `TestDeprovisionSCIMUser_PersistsDeprovisionedAccountState`; `TestUpdateSCIMUser_HardFailsWhenBackendCannotPersistDeprovision`; `TestLoginBlockingTransitions_RevokeEveryCredential` (every login-blocking transition, one table) | None identified for `DELETE`. See SCIM-4 for the other deprovision signal (fixed in #3491, merged 2026-10-20). Applies to SCIM-managed accounts only; for `sso:` accounts see SCIM-7. |
| SCIM-4 | Elevation of privilege | **Deactivate (`active=false`) does not revoke PATs.** Most IdPs disable a user with `PATCH`/`PUT active=false` and later re-enable them with `active=true`, not with `DELETE`. | `UpdateSCIMUser` marks the account deprovisioned (login blocked), terminates all sessions, evicts the auth cache and purges step-up grants. A PAT is refused while the account is blocked. Since #3491 (merged 2026-10-20) a deactivation also revokes every PAT in the same transaction and evicts them from the auth cache after commit, as `DELETE` does. | `internal/core/scim.go` `UpdateSCIMUser`; `TestUpdateSCIMUser_DeactivatePersistsDeprovisionedAccountState`; `TestUpdateSCIMUser_DeactivateThenReactivate`; `TestUpdateSCIMUser_DeactivateRevokesPATs`; `TestLoginBlockingTransitions_RevokeEveryCredential` (every login-blocking transition, one table) | **Fixed in #3491 (merged 2026-10-20).** Was GAP #3419: unlike `DELETE`, `UpdateSCIMUser` never revoked the user's PATs, so a PAT (possibly with no expiry) was inert while the account was deactivated and valid again the moment the IdP re-enabled it, with no re-authorization. #3491 revokes them on deactivation; `TestUpdateSCIMUser_DeactivateRevokesPATs` covers PUT and PATCH (rows revoked, re-enable returns `ErrPATRevoked`). SCIM-managed accounts only; for `sso:` accounts see SCIM-7. |
| SCIM-5 | Denial of service | A hostile or mistaken IdP push locks the install out: it deactivates, deletes, or removes the last administrator (directly or through a group). | Last-admin guard on SCIM user deactivation, SCIM user delete, and SCIM group replace / patch / delete, group-aware, taken under the cross-replica `lastAdminGuardLockKey` plus the in-process account-state mutex; a lookup error fails closed. | `internal/core/scim.go` `guardLastAdminDeactivation`; `TestUpdateSCIMUser_RefusesLastAdminDeactivation`; `TestUpdateSCIMUser_RefusesLastAdminDeactivation_ViaGroupMembership`; `TestGuardLastAdminDeactivation_FailsClosedOnIsGlobalAdminError`; `TestPatchSCIMGroup_RefusesRemovingLastAdminMember`; `TestDeprovisionSCIMGroup_RefusesWhenGroupHoldsLastAdmin`; `TestConcurrency_UpdateSCIMUser_ExactlyOneOfTwoAdminsDeactivated`; `TestConcurrency_DeprovisionSCIMUser_ExactlyOneOfTwoAdminsRemoved`; `TestConcurrency_UpdateSCIMUser_CrossReplicaPostgres_LastAdminGuard` (Postgres-gated) | The guard protects the last administrator only; the SCIM token can still disable every other account that is SCIM-managed (SSO-claimed accounts are excluded since #3493, which also means the guard never has to consider them). |
| SCIM-6 | Elevation of privilege | Routine IdP sync undoes an incident-response lockout (`active=true` re-sent for every user). | Reactivation clears only a prior SCIM deprovision; an administrator suspension, a forced password reset and a pending first login are preserved through deactivate and reactivate. | `internal/core/scim.go` `applySCIMActiveState`; `TestUpdateSCIMUser_AdminSuspensionSurvivesReactivation`; `TestUpdateSCIMUser_ForcedResetSurvivesDeactivateReactivate`; `TestUpdateSCIMUser_DeactivateKeepsAdminSuspension` | None identified. |
| SCIM-7 | Elevation of privilege | **Offboarding gap for SSO/JIT-claimed accounts.** The IdP disables a user, or the directory deactivates them over SCIM, but the account was created just-in-time by SSO (or a native account claimed by SSO sign-in). Its sessions and PATs stay valid. | Opt-in per provider: `sso.providers[].scim_offboarding` (default off) lets SCIM `active=false` and `DELETE` deactivate or deprovision that provider's `sso:` accounts and revoke their sessions and PATs in the same transaction (`scimMayOffboard`, `UpdateSCIMUser`, `DeprovisionSCIMUser`; `TestJITOffboardingGap_PATSurvivesSCIMDeactivation` key_on, the `sso-offboarding` rows of `TestLoginBlockingTransitions_RevokeEveryCredential`, `TestSCIMOffboarding_LastAdminGuardHolds`). With the key off, none, by decision. Every SCIM entry point refuses an `sso:`-scheme account as not SCIM-managed, so a SCIM deactivation or `DELETE` for it changes nothing and revokes nothing; this model finds no other IdP-driven disable path (SSO reconcile changes groups and roles, not account state). The account keeps working until a Keyorix administrator suspends it (login blocked, session and PAT cache entries evicted) or revokes its PATs. **A native account claimed by an SSO sign-in kept its local password until JIT-OFFB-LOCAL-LOGIN-1:** the claim writes only `external_id` (`ClaimUserExternalIDIfUnset`, via `resolveSSOUser`), and the password gate in `VerifyPasswordCredentials` checked the active flag and account state but not `external_id`, so the leaver could sign in with the old password after the IdP disabled them (verified 2026-12-08 on `main`). Now every local completion (password, TOTP, WebAuthn second factor, passwordless) refuses an `sso:` account that is not a global administrator (`ssoLocalLoginRefused`). An IdP ending a session is not honoured either: Keyorix keeps no IdP token or session id. | `internal/core/scim.go` `scimOwned`; `internal/core/sso.go` `provisionSSOUser`, `ssoExternalID`; `TestSCIMEntryPoints_SSOClaimedAccountIsNotSCIMManaged`; `TestProvisionSCIMUser_RejectsReservedSSOExternalID`; `TestEnsureSSOUser_AutoProvision_CreatesUser`; `TestSuspendUser_EvictsCachedSessionAndPATImmediately`; `TestRevokePAT_EvictsFromAuthCacheImmediately` | **GAP, known and accepted until fixed: BACKLOG `JIT-OFFBOARDING-GAP`. Partly closed by JIT-OFFB-SCIM-ADOPT-1 for providers with `scim_offboarding` on whose IdP pushes SCIM deactivations (the account is deactivated, so the kept local password stops working too); open for every other case below.** Decided by the maintainer 2026-10-20 (option A: `sso:` accounts are not SCIM-managed, #3493). An IdP-side disable or SCIM deactivation does **not** revoke a JIT/SSO-claimed account's PATs and sessions; they survive until a Keyorix administrator deactivates the account or revokes the tokens. The cited tests prove the refusal and the manual paths; no test proves an IdP-driven revocation, because none exists. Deployments that rely on the IdP as the offboarding control should disable these accounts in Keyorix as part of the leaver process and prefer short PAT lifetimes. Offboarding timeline per credential, options and the proposed fix: `docs/design/jit-offboarding.md` (PROPOSED), which also recorded that an SSO-claimed native account kept its local password login after the IdP disabled the user. **Local login closed (JIT-OFFB-LOCAL-LOGIN-1, F3, NA-3 b):** an `sso:` account that is not a global administrator is refused password, TOTP and passkey sign-in (`INV-CORE-sso-account-no-local-login`, `TestSSOClaimedAccount_EveryLocalLoginPathRefused`); SSO-linked global administrators keep local sign-in as the break-glass and are listed at startup and by `admin validate --posture`. Sessions and PATs already issued are unchanged by this. |
| SCIM-8 | Elevation of privilege | **A failed offboarding reads as done.** A deactivation or `DELETE` is rolled back by a storage failure (transient error, deadlock, lost conditional write, a failed PAT revoke), but the IdP is told `404`, concludes the user no longer exists and never retries, so the account stays active with its sessions and PATs. | The SCIM user handlers map errors by `errors.Is` on core/storage sentinels (`writeSCIMWriteError`, `server/http/handlers/scim_errors.go`): `404` only for a user that is positively absent or not SCIM-managed; `409 uniqueness` for an email/`externalId` taken; `409` for the last-admin refusal; `503` + `Retry-After` for write contention or a lost conditional state write; `500` with a generic detail for anything else. The deprovision transaction is all-or-nothing, so a `500`/`503` means nothing was revoked and the retry is correct. The status table is in [CONFIGURATION.md](../../CONFIGURATION.md#status-codes-on-a-failed-scim-user-request). | `server/http/INVARIANTS.d/INV-HTTP-scim-failure-never-not-found.md`; `TestSCIM_UserWriteStorageError_Is500NotNotFound`; `TestSCIM_UserWriteContention_Is503RetryAfter`; `TestSCIM_UserWriteStateConflict_Is503RetryAfter`; `TestSCIM_UserWriteNotFound_Is404`; `TestSCIMWriteErrorStatus_Classes` | **Fixed for Users (#3494) and Groups (#3620).** The Groups handlers use the same classifier (`TestSCIM_GroupStorageError_Is500NotNotFound`, `TestSCIM_CreateGroupStorageError_Is500`). |
| SSO-1 | Spoofing / elevation of privilege | **Account binding.** An IdP (or a second, weaker IdP) asserts an existing user's email and logs in as them. | `resolveSSOUser` resolves the provider-scoped `external_id` first, then falls back to email only when the email is explicitly verified (SAML: the provider's `TrustAssertedEmail`); an account bound to a different provider is refused; claiming a never-federated account is a column-scoped, conditional write followed by a re-read, so a deleted or suspended account is not resurrected and a lost race to another provider is refused. | `internal/core/sso.go` `resolveSSOUser`; `TestResolveSSOUser`; `TestResolveSSOUser_LostClaimToOtherProviderIsRefused`; `TestResolveSSOUser_ClaimIsColumnScopedAndReReads`; `TestCompleteSAML_CrossProviderEmailTakeoverRejected`; `TestCompleteSAML_JITProvisionDoesNotReuseUnverifiedEmailMatch` | A provider an operator marks as trusting asserted email is trusted to own every address it asserts; that is a configuration decision, not a control. Side effect of the claim (the account looked SCIM-managed, #3418) is fixed in #3493 (merged 2026-10-20). A claimed account keeps its local password and factors, but since JIT-OFFB-LOCAL-LOGIN-1 they no longer sign it in unless it is a global administrator: see SCIM-7 and `docs/design/jit-offboarding.md`. |
| SSO-2 | Elevation of privilege | IdP group membership is frequently self-service: a group mapped to an ordinary role is used to reach admin. | Reconcile never adds a user to an admin-conferring group and never grants an admin-bypass role or any role carrying `roles.assign` from an asserted group; a failure of the guard itself is a failed step, not a silent skip. | `internal/core/sso.go` `reconcileSSOGroupAdditions`, `applySSOManagedRole`; `TestReconcileSSOGroups_RefusesAdminGroupEscalation`; `TestIDPAutoGrantOfRoleIsEscalation`; `TestCompleteSSO_DecidedRoleEscalationIsStillABlockNotARefusal`; `TestCompleteSSO_RoleEscalationGuardLookupFailureRefusesTheLogin`; `TestCompleteSAML_GroupEscalationGuardLookupFailureRefusesTheLogin` | The same predicate guards SCIM group membership. Admin roles for SSO users are granted by an administrator, not by the IdP. |
| SSO-3 | Elevation of privilege | **Revocation is not honoured.** The IdP stops asserting a group or role, the removal fails, and the login is still allowed, leaving the user with the stale privilege for the session's lifetime. | Any reconcile step that did not apply, including a removal refused by the last-admin guard, refuses the login: no session is minted, and exactly one failed audit event names every step and the counts already applied (`auth.sso_reconcile_refused`, or `auth.sso_reconcile_last_admin_removal_refused`). A groups claim that is present but empty reconciles to zero; an absent claim changes nothing. | `internal/core/INVARIANTS.d/INV-CORE-sso-reconcile-refusal-no-session-audited.md`; `TestCompleteSSO_FailedGroupRemovalRefusesTheLogin`; `TestCompleteSAML_FailedRemovalWithNothingElseToChangeIsAudited`; `TestCompleteSSO_EmptyGroupsClaimReconcilesToZero`; `TestCompleteSAML_EmptyGroupsAttributeReconcilesToZero`; `TestCompleteSSO_AbsentGroupsClaimLeavesMembershipsAlone` | Partial changes already applied before a failing step are not rolled back (documented, class C in the atomicity ledger). |
| SSO-4 | Denial of service | **SSO-managed sole administrator.** The install's only administrator holds the role through an IdP group; the IdP stops asserting it (or asserts it wrongly), and the install is left with no administrator or no way in. | The last-admin guard refuses the removal, and the login is refused with an audited reason that names both ways back: the IdP re-asserting the group, or a second administrator. The offline path is `keyorix-server admin recover-admin`, which works for an SSO-only administrator with no password. The IdP's revocation wins by decision (#2903); the install is recoverable, a session minted with revoked admin is not. | `internal/core/sso.go` `reconcileSSOGroupRemovals`; `TestCompleteSSO_LastAdminGroupRemovalRefused`; `TestCompleteSAML_LastAdminGroupRemovalRefused`; `TestCompleteSAML_LastAdminRoleRevocationRefused`; `TestCompleteSAML_AdminGroupRemovalWithASecondAdminSucceeds`; `TestPerformRecoverAdmin_SSOOnlyLastAdminWithNoPassword` | **Posture, accepted:** with a single SSO-managed administrator an IdP outage-of-assertion or a mis-edited group locks that administrator out until the IdP is fixed or an operator with host access and the recovery key runs `recover-admin` (AUTH-9). Deployments should keep a second administrator that does not depend on the same IdP group. |
| SSO-5 | Elevation of privilege | An administrator resets or reissues a password for an SSO-only user, creating a local credential that bypasses the IdP (and its MFA, offboarding and group policy). | `ReissueOneTimePassword` refuses an SSO-only user, a suspended user, the actor's own account and a target above the actor's rank; the issued password is expiring and restricted. | `internal/core/INVARIANTS.d/INV-CORE-reissue-one-time-password-never-takes-over.md`; `TestReissueOneTimePassword_RefusesSSOOnlyUser`; `TestReissueOneTimePassword_RefusesSuspendedUser`; `TestReissueOneTimePassword_AdminRankCeiling` | The offline `recover-admin` path deliberately can issue a one-time password for an SSO-only administrator (SSO-4); that is host access plus the recovery key. |

## 4. Residual risks specific to this component

- **The SCIM token is a long-lived shared secret chosen by the operator.**
  Its only server-side control is a 20-byte floor (#3397) and a per-IP,
  per-replica throttle. Treat it like a root credential for the directory:
  generate it (`openssl rand -base64 32` or
  `keyorix-server admin generate-secrets`), scope it at the network edge
  to the IdP's addresses, rotate it on staff change.
- **SCIM reach was wider than "accounts SCIM created" (#3418), and the
  deactivate signal did not revoke PATs (#3419).** Both are fixed in
  #3493 and #3491 (both merged 2026-10-20). An install running a build
  older than those two should assume a SCIM token holder can disable
  native accounts that signed in through SSO, and that a PAT survives a
  deactivate and re-enable.
- **SSO/JIT accounts are not offboarded by the IdP (SCIM-7, BACKLOG
  `JIT-OFFBOARDING-GAP`).** Since #3493 an account whose `external_id` is
  `sso:<provider>:<sub>` is not SCIM-managed, so an IdP disable or SCIM
  deactivation leaves its PATs and sessions alive until a Keyorix
  administrator suspends the account or revokes the tokens. An install
  that enables `scim.enabled` and any enabled SSO provider with
  `auto_provision` (SCIM is install-wide, so any such provider counts) gets
  a `SECURITY:` warning naming those providers at server start, in
  `keyorix-server admin validate` and as `security.scim_jit_unmanaged_warning`
  in `GET /api/v1/system/info`: JIT accounts are not deactivated by SCIM,
  offboard them on the IdP/SSO session side, and a `scim_managed` column
  (option B) is the planned fix if the combination is used. The ownership
  rule itself is unchanged. Operators upgrading should also check for SCIM-created rows with an `sso:`
  `externalId` (`docs/UPGRADING.md` section 6v).

  Since JIT-OFFB-LOCAL-LOGIN-1 such an account, unless it is a global
  administrator, can no longer start a new sign-in with a local password,
  TOTP or passkey, so an IdP disable does stop new sign-ins; what it does
  not end is listed next.

  **Stated plainly: a JIT/SSO-claimed account cannot be offboarded through
  SCIM or the IdP.** Its PATs and sessions survive an IdP disable until a
  Keyorix administrator suspends, deactivates or deletes the user
  (`SuspendUser` and `DeleteUser` in `internal/core` both revoke every PAT
  and delete every session in the same transaction), until each PAT's own
  expiry passes, or until the session lifetime ends. The last bound is
  12h by default (`session.absolute_ttl`, `SessionConfig.GetAbsoluteTTL`);
  only an explicit `"0"` lets a session refresh indefinitely. The inactivity sweep
  (`SuspendInactiveUsers`, `internal/core/inactivity_suspend.go`) is **not
  scheduled**: its only caller is the on-demand
  `POST /api/v1/admin/jobs/suspend-inactive-users` handler
  (`keyorix user suspend-inactive --days N`), and no entry in
  `schedulerStarts` (`server/main.go`) runs it, so it is no compensating
  control unless an operator invokes it. It also skips global
  administrators. The exact leaver steps are in
  [CONFIGURATION.md, "Offboarding an SSO / JIT account"](../../CONFIGURATION.md#offboarding-an-sso--jit-account).
- **A SCIM storage failure is not "not found" (SCIM-8; #3494 users, #3620
  groups; both fixed).** The SCIM user and group handlers classify errors by
  sentinel (`writeSCIMWriteError`): `404` only for a positively absent or
  not-SCIM-managed object, `500` with a generic detail for any other storage
  error. A new IdP-visible status for a failure mode must be added there and
  to `TestSCIM_UserWriteStorageError_Is500NotNotFound` /
  `TestSCIM_GroupStorageError_Is500NotNotFound`.
- **Single IdP-managed administrator (SSO-4)** is recoverable but not
  self-healing.
- System-wide residuals (authentication cache window) are in
  [authentication.md](authentication.md).
