- **INV-CORE-security-mutation-audit-same-tx** A grant-shaped security mutation
  (one that adds access, a credential, a principal or changes a preventive
  control: every direct, JIT, SSO, baseline and access-request role grant, group
  role grant and membership, permission and role-definition change, break-glass
  activation (whose audit refusal alone commits it degraded with owed records instead,
  INV-CORE-break-glass-never-unrecorded), share create, a share or role UPDATE that widens access (see
  below), secret ACL grant, machine identity create /
  token issue / role grant, PAT create, `CreateUserWithAssignments` and
  `CreateUserAudited`, project/environment create, update and restore
  called with `WithMutationAuditActor` (EXCEPT enabling a project's MFA requirement,
  and project and environment DELETE: those narrow access and are owed revocations,
  INV-CORE-revocation-audit-owed), SoD policy create/delete, and, since
  AUDIT-TX-3, group create/update/restore, user update / reactivate / restore,
  the credential half of an OTP reissue, SCIM user and group provisioning writes,
  invitations, access request create / partial approval, notification channel and retry
  policy changes, anomaly config, rotation policies, alert escalation policies,
  risk exception create/approve, legal hold lift (placing one is owed since
  AUDIT-OUTAGE-LEGALHOLD-1, INV-CORE-revocation-audit-owed), machine and token
  classification, access review campaign open/close; since UNLOCK-AUDIT-1, an admin
  login-lockout unlock and a secret resume; since AUDIT-FAILCLOSED-GOVERN-2 (#4718), OIDC
  binding create, machine-token classify by id, user-to-machine migration, dynamic-secret
  config create (with its insecure-transport row) / classify / enable and lease renew,
  membership invite and every transition except to revoked, Connect ref-grant create (the
  connector's first one too: it opens ADR-082 delegation to non-owners, #5067) and the
  delete of a connector's LAST grant (it unscopes the connector), and since T02 a role delete
  whose ref-grant cascade removes a connector's last grant (it takes `connectRefGrantLockKey` of
  every connector it touches, in ascending ID order), since AUDIT-CONNECT-FAILCLOSED-1 a
  tagged secret access schedule REPLACEMENT (it may widen the read window) and DELETE (it removes
  the read window), break-glass review,
  access-review attest, anomaly acknowledge, an anomaly marked alerted with its
  security.anomaly_detected row (AUDIT-FAILCLOSED-TAILS-1), audit-chain re-encoding, the security-posture
  snapshot with its change events, and the soft-delete, compliance-record and login-attempt
  purges; since AUDIT-FAILCLOSED-MFA-1 (#4718, #4963), MFA enrolment start, activation, disable
  and recovery-code regeneration, passkey registration and removal of the last passkey (one
  of several is an owed revocation, #5099), the WebAuthn re-auth grant,
  the restricted-read step-up grant, and the out-of-band display record of an MFA-reset or
  reissued one-time password; a refused row on a re-auth or step-up grant is a post-verdict
  denial answered like a wrong code, never 503) writes its audit row(s)
  through the transaction-scoped store as the LAST statements of its own
  transaction, via `withAuditedMutation` (`mutation_audit_tx.go`). A write that
  does not persist (error or panic) returns `ErrMutationAuditUnavailable` and the
  transaction rolls back; a transaction that wrote no audit row at all is refused
  the same way. Off-box side effects (SIEM, live tail) run only after the commit;
  notifications after that. Revocations are deliberately NOT covered: they are
  never blocked by the audit log (Andrei 2026-10-14) and are governed by
  INV-CORE-revocation-audit-owed. A request that narrows AND widens (deactivate + identity
  change, SCIM removals + adds/rename, MFA on + rename, OTP reissue, a role update that
  removes and adds permissions, a share update that lowers one part and raises the other) is
  split, its widening half fails closed here: INV-CORE-mixed-request-split. `UpdateRole` and
  `UpdateSharePermission` go either way and are classified per call from what they change
  inside their transaction: any added permission, a higher share permission, a later or
  cleared expiry is a grant and fails closed; a change that only narrows or changes no
  access is owed (INV-CORE-revocation-audit-owed, REVIEW-2 on #3367). The classification
  must hold until the write: `UpdateSharePermission` reads the share with
  `LockShareRecordForUpdate` (PostgreSQL `FOR UPDATE`) in each of its transactions, so no
  other writer can change it in between (SHARE-CAS-1); `UpdateRole` classifies from the
  permission set it reads and changes in the same transaction. Why: a crash or refused append between the commit and the
  row left a grant with no audit record (REVIEW-1, AUDIT-TX-2). Inventory:
  `docs/specs/security-mutation-audit-inventory.md`.
  Guard: `internal/core` `TestSecurityMutationAudit_RowExistsIffMutationCommitted`
  (SQLite always, PostgreSQL pg-gated; error, effect-then-error, panic, and a
  goroutine death at the append), `TestWithAuditedMutation_NoRowFailsClosed`,
  `TestSecurityMutationAudit3_RowExistsIffMutationCommitted` (AUDIT-TX-3: 41
  kinds incl. `unlock-user` and `resume-secret`, same matrix), `server/faultops`
  `TestSecurityMutationAuditFailure_FailsClosedChangesNothing` (28 REST/gRPC ops,
  no tolerance; break-glass activation:
  `TestBreakGlassActivation_AuditFailure_CommitsDegradedWithOwedRecords`) and
  `TestAuditTx3Mutation_AuditFailureFailsClosedChangesNothing` (38 more, unlock and
  secret resume included), the
  per-call classification by
  `TestSecurityMutationAudit_UpdateRole_ByDirection`,
  `TestSecurityMutationAudit_UpdateSharePermission_ByDirection` and
  `server/faultops` `TestRoleEditorUpdate_AuditFailure_ByDirection`,
  `TestShareUpdate_AuditFailure_ByDirection`, the locked classification read by
  `TestUpdateSharePermission_ClassifiesFromALockedRead` and (pg-gated, two
  replicas) `TestCTAReview_UpdateSharePermission_NeutralVsConcurrentNarrowing_CrossReplicaPostgres`,
  `_PreservedExpiryVsConcurrentShortening_CrossReplicaPostgres`, `internal/solewriter`
  `TestTracker_GrantWithItsAuditRowIsOneFencedWrite` (pg-gated), the #4718 families
  `TestMachineTrustAuditRows_ChangeCommitsWithItsRowOrIsOwed`,
  `TestDynamicSecretAuditRows_ChangeCommitsWithItsRowOrIsOwed`,
  `TestMembershipConnectAuditRows_ChangeCommitsWithItsRowOrIsOwed`,
  `TestGovernanceRetentionAuditRows_ChangeCommitsWithItsRowOrNothing` (SQLite always,
  PostgreSQL pg-gated), `TestSetSecretSchedule_FirstScheduleOwed_ReplacementFailsClosed` and
  `TestSetSecretSchedule_ConcurrentFirstSet_RetriesAsReplacement` (the schedule's direction),
  `TestDeleteSecretSchedule_FailsClosed` (the schedule delete),
  `TestDeleteRole_RefGrantCascadeThatUnscopesAConnectorFailsClosed` and (pg-gated)
  `TestDeleteRole_RefGrantCascadeConcurrentWithLastGrantDelete_ExactlyOneWidens_Postgres` (T02, the
  role delete's ref-grant cascade), and the static guard `internal/core/guards`
  `TestPostCommitAuditDiscardGuard_EveryHitIsFixedOrExempt` (a committed change that discards
  its post-commit audit writer's result; exemptions in `docs/audit-discard-exempt.d/`).
  Since AUDIT-FAILCLOSED-LOGIN-1 (#4718): a login completed by TOTP / recovery code /
  WebAuthn / passkey / SAML / OIDC commits its session with its login row
  (`mintAuditedLoginSession`), as do SSO JIT provisioning, impersonation start, the
  setup-link spend, and the invitation accept's account and accept steps; a second-factor
  or passkey login whose row is refused is a post-verdict denial answered and counted like a
  wrong factor, never 503 (#5098, `TestVerifyMFA_LoginRowRefusedIsIdenticalToAWrongCode`).
  Since AUDIT-OUTAGE-FOLLOWUP-1 item 3 the password-only login does the same: its session
  commits with its `auth.login` row (`mintAuditedLoginSessionFor`, setup-only sessions
  included), the transport writes no second row, and a refused row is a post-verdict
  denial byte-identical to a wrong password (`TestPasswordLogin_SessionCommitsWithItsLoginRow`,
  `TestLogin_PasswordOnlyLoginRowRefusedIsIdenticalToAWrongPassword`). With it, no
  new interactive login completes during an audit outage; degraded break-glass (ADR-112
  Amendment 6) needs a signed-in user, so it is not a way in (`TestVerifyMFALogin_AuditRefusalLeavesNoSessionAndGivesTheTOTPStepBack`,
  `TestCompleteSAML_LoginRowRefused_NoSession`,
  `TestProvisionSSOUser_JITRowRefused_NoAccountAndNoSession`,
  `TestStartImpersonation_RefusedWhenItsRowIsRefused`,
  `TestCompleteInvitationAccept_AcceptRowRefused_Undone`).
  Since AUDIT-FAILCLOSED-ACCOUNTS-1 (#4718, ask 4718-setup-consume-split (a)): the
  password-setup consume's grant (link spend, password, session or MFA challenge) commits
  with setup_token.consumed and account.setup_completed, after its owed credential
  revocation (INV-CORE-mixed-request-split;
  `TestCompletePasswordSetup_GrantRowRefused_LinkLiveAndNothingGranted`).
  Since FIX-AUDIT-OUTAGE-ADMIN-CLI-1 item 3 (G9) the first-admin bootstrap
  (`BootstrapSystem`) writes `user.created` and `project.created` as the last writes of its
  transaction: a refused row leaves no admin, no default project and no `system_initialized`
  marker, the bootstrap token stays armed, and the REST `InitSystem` handler answers 503 `audit_unavailable`
  (`TestBootstrapSystem_AuditOutage_InitializesNothing`, SQLite and the Postgres twin).
  Since AUDIT-PWCHANGE-1 the self-service password change (`ChangePassword`) writes
  `auth.password_changed` as the last statement of the transaction that sets the new hash,
  clears a restriction and ends the caller's other sessions: a refused row is
  `ErrMutationAuditUnavailable`, the old password stays valid and no session is ended, and
  REST POST /auth/change-password answers 503 `audit_unavailable`
  (`TestChangePassword_AuditRefused_PasswordUnchanged`, SQLite and PostgreSQL pg-gated;
  `server/http/handlers` `TestChangePassword_AuditOutage_503NothingChanged`). Its denial row
  (`auth.password_reuse_refused`) and the post-commit history, eviction and PAT tail stay
  best-effort.
  **Not covered**: the rows the inventory's "Remaining" section lists with a
  reason (the invitation accept's automatic sign-in, whose `auth.login` the transport writes
  after delivery; the bulk access-request approve/reject summaries; the operator-configured
  startup settings; `user.deactivation_cleanup_failed`); a new grant path that does not use
  `withAuditedMutation` is detected only in the shape the post-commit discard guard
  recognises (its doc comment lists what it does not see). `SetUserRoles` is not on that
  list: the inventory splits it into owed removals (commit 1, `role.removed`) and in-transaction
  additions that fail closed (commit 2, `role.assigned`; its "Mixed requests" table,
  INV-CORE-mixed-request-split, `TestSetUserRoles_AuditOutage_NeverLosesARole`,
  `TestSetUserRoles_RefusedAdditionChangesNothing`). Nor is the narrowing branch of a mixed
  per-call update (owed, same table), nor the MFA/WebAuthn credential lifecycle and step-up
  (fail closed since AUDIT-FAILCLOSED-MFA-1, above).
