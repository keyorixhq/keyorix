package core

import "errors"

// Sentinel errors for common failure modes. Use errors.Is to test for these
// across wrapped error chains.
var (
	// ErrIncorrectCurrentPassword is returned when a password-change or profile-update
	// request supplies the wrong current password.
	ErrIncorrectCurrentPassword = errors.New("incorrect current password")

	// ErrPasswordPolicy is matched (errors.Is) by ChangePassword's refusal of a new
	// password that breaks the password policy or reuses a recent password. The error
	// text is the policy's own message ("password must not contain your username,
	// ...") and is safe to show the caller, who needs it to pick another password;
	// any other ChangePassword failure may carry storage detail and is not.
	ErrPasswordPolicy = errors.New("password policy refused the new password")

	// ErrPasswordReused is matched by the refusal of a new password found in the
	// account's password HISTORY. It also matches ErrPasswordPolicy. The refusal
	// tells the caller something about past passwords, so ChangePassword counts it
	// against the account lockout and the HTTP layer keeps the login-budget slot,
	// exactly as for a wrong current password.
	ErrPasswordReused = errors.New("new password matches a previous password")

	// ErrUserAlreadyExists is returned when a user-creation or update request
	// collides with an existing username or email.
	ErrUserAlreadyExists = errors.New("user already exists")

	// ErrInvalidBootstrapToken is returned when the supplied bootstrap token is
	// missing, empty, or does not match the server's configured token.
	ErrInvalidBootstrapToken = errors.New("invalid bootstrap token")

	// ErrBootstrapAPIDisabled is returned (together with ErrInvalidBootstrapToken)
	// when the server has no bootstrap token configured, so system initialisation
	// over the API is switched off. Matched by sentinel so the HTTP layer can give
	// it its own typed code.
	ErrBootstrapAPIDisabled = errors.New("system initialisation over the API is disabled")

	// ErrInvalidInput is returned when a caller supplies a logically inconsistent
	// or out-of-range parameter (e.g. a time range where Since >= Until).
	ErrInvalidInput = errors.New("invalid input")

	// ErrInvalidAuditRetentionDays is returned by PurgeAuditLogs when the caller
	// supplies a retention window that is below the minimum 7-day floor.
	ErrInvalidAuditRetentionDays = errors.New("invalid retention_days")

	// ErrLegalHoldActive is the refusal of a hard-delete purge while a deployment-wide
	// legal hold is active. The purge changed nothing; a client refusal, not a fault.
	ErrLegalHoldActive = errors.New("a deployment-wide legal hold is active")

	// ErrAuditRestartUnfinished is the refusal of an audit purge or a checkpoint
	// key change while a segment restart is unfinished (ADR-134 §10.1 rule 6,
	// §10.2 rows 19-20). Nothing was changed; the operator completes the restart
	// with restart-chain --resume-seal first.
	ErrAuditRestartUnfinished = errors.New("a segment restart is unfinished")

	// ErrOlderReplicaLive is the refusal of an audit purge while another replica
	// that heartbeated within the registry's TTL runs an older build (#6330): the
	// retention anchor a newer build writes is not parseable by an older one.
	// Nothing was changed; the operator stops or upgrades the older replica first.
	ErrOlderReplicaLive = errors.New("an older replica is running")

	// ErrUserActiveStateConflict is returned by UpdateUser when a request that
	// explicitly asserts IsActive (an actual flip or a redundant same-value set)
	// loses a race against another concurrent UpdateUser call touching the same
	// user's active state — the row's persisted is_active moved away from the
	// value this call observed (wasActive) between its GetUser read and its
	// conditional write (storage.Storage.UpdateUserIfActiveStateMatches).
	// Mirrors TransitionMachineIdentity's #388 lost-race handling and
	// UpdateProjectInvitation's #412 "no longer pending" refusal: the caller
	// must retry against the current state, not have its change silently
	// dropped or silently clobber the winner.
	ErrUserActiveStateConflict = errors.New("user's active state changed concurrently")

	// ErrUserAccountStateConflict is returned by the SCIM lifecycle writes
	// (UpdateSCIMUser's deactivate/reactivate, DeprovisionSCIMUser) when the
	// row's persisted account_state moved away from the value they read before
	// computing the new one — e.g. a concurrent SuspendUser on another replica
	// committed in between (storage.Storage.SetAccountStateIfMatches matched no
	// row). The SCIM write is refused rather than reverting that state; the IdP
	// retries against the current state (C-RACE-FIX-B2, follow-up to
	// #2653/#2654).
	ErrUserAccountStateConflict = errors.New("user's account state changed concurrently")

	// ErrNotSCIMManaged is returned (wrapped) by the SCIM user operations for an
	// existing account SCIM does not own (scimOwned). The SCIM transport answers it
	// exactly like a missing id (404), so the response never confirms the account
	// exists (#120, #G85). Matched with errors.Is, never by text (#3494).
	ErrNotSCIMManaged = errors.New("not a SCIM-managed account")

	// ErrEmailInUse is returned (wrapped) by UpdateSCIMUser when the requested email
	// belongs to a different user, from the up-front check or from the unique index
	// catching a concurrent writer (storage.ErrDuplicateEmail). SCIM: 409 uniqueness.
	ErrEmailInUse = errors.New("email already in use by another user")

	// ErrSCIMUserExists is returned by ProvisionSCIMUser when a user with the same
	// externalId or email already exists. SCIM: 409 uniqueness.
	ErrSCIMUserExists = errors.New("a user already exists for this externalId/email")

	// ErrLastAdminDeactivation is guardLastAdminDeactivation's refusal: the target
	// is the install's last administrator. A deliberate, permanent refusal, unlike a
	// storage failure while the guard reads roles (that one stays a server error so
	// the caller retries). SCIM: 409.
	ErrLastAdminDeactivation = errors.New("refusing to deactivate the last install administrator")

	// ErrSCIMMemberNotManaged is returned (wrapped) by the SCIM group writes when a
	// requested member is not a SCIM-managed account (a native or SSO account, or no
	// such user, #167). The request's fault: SCIM 400 invalidValue (#3620).
	ErrSCIMMemberNotManaged = errors.New("SCIM can only add SCIM-managed users to a group")

	// ErrSCIMGroupConfersAdmin is returned (wrapped) by the SCIM group writes when the
	// change would add members to a group that grants an escalation-tier role. A
	// deliberate, permanent refusal, never retried: SCIM 403 (#3620).
	ErrSCIMGroupConfersAdmin = errors.New("SCIM cannot add members to a group that grants administrative roles")

	// ErrSCIMGroupStateUnavailable is returned (wrapping the read's error) by
	// ReplaceSCIMGroup and PatchSCIMGroup when a pure member removal COMMITTED but the
	// group could not be read back afterwards. The change is applied: a revocation's
	// read-back runs after its commit, never inside it (REVIEW-3775 F1). SCIM PATCH: 204.
	ErrSCIMGroupStateUnavailable = errors.New("the SCIM group change was applied, but the group could not be read back")

	// ErrLastAdminGroupGuard is returned (wrapped) when a group delete or membership
	// change is refused because it would leave the install, or a project, with no
	// administrator (the guardLast*Group* family). A permanent refusal, unlike a storage
	// failure while a guard reads (that one stays a server error). SCIM: 409 (#3620).
	ErrLastAdminGroupGuard = errors.New("refusing a group change that would remove the last administrator")

	// ErrNotProjectMember is returned by RemoveProjectMember when the target
	// user holds no role grant in the project — a benign no-op distinguishable
	// (via errors.Is) from a real refusal such as guardLastProjectAdmin's,
	// which callers must NOT treat the same way (#G54).
	ErrNotProjectMember = errors.New("user is not a member of this project")

	// ErrMembershipStateConflict is returned by TransitionMembership when it
	// loses a race against a concurrent TransitionMembership call on the same
	// project membership — the row's persisted state moved away from the
	// value this call observed between its read and its conditional write
	// (storage.Storage.TransitionProjectMembershipState). #G42: mirrors
	// ErrUserActiveStateConflict/ErrMachineStateConflict — the caller must
	// retry against the current state, not silently clobber (or be clobbered
	// by) the transition.
	ErrMembershipStateConflict = errors.New("project membership's state changed concurrently")

	// ErrInsufficientAdminAuthority is returned by UpdateUser, DeleteUser,
	// RestoreUser, SuspendUser/ReactivateUser/RequirePasswordReset,
	// RevokeUserSessions, and ResendAccountSetupLink when a non-zero, non-self
	// ActorID/actorID/adminID fails requireEqualOrGreaterAdminAuthority against
	// the target: the actor holds users.write (or the operation's equivalent
	// gate) but not, at every scope, every permission the target already holds
	// -- the same admin-rank ceiling impersonation and the /system
	// active-transition proxy already enforce. Wraps the underlying ceiling
	// error (%w) so callers that need the specific permission name for
	// logging can still unwrap it; HTTP/gRPC error mapping must NOT return
	// that detail to the client (see clientSafe/mapUserError) -- only
	// errors.Is(err, ErrInsufficientAdminAuthority) to pick the status code.
	// S1, CLI-split inventory #2012.
	ErrInsufficientAdminAuthority = errors.New("insufficient admin authority")

	// ErrCannotActOnSelf is returned by UpdateUser (self-deactivation) and
	// mirrors the same self-action guard DeleteUser/accountStateAction/
	// RevokeUserSessions already enforce at the HTTP handler layer for their
	// own operations -- UpdateUser had none, unlike every sibling in this
	// family (S1b, CLI-split inventory #2012).
	ErrCannotActOnSelf = errors.New("cannot perform this action on your own account")

	// ErrMembershipAuthorityRequired is returned by TransitionMembership when
	// the caller does not hold roles.assign at the membership's real project
	// — distinguishable (via errors.Is) from a generic storage failure so a
	// caller (e.g. TransitionMembershipProxy) can classify it as a 403, not
	// a 500 (F6 sweep, 2026-09-22). It also matches ErrPermissionDenied, so every
	// transport answers it as a refusal (#4163, authzdiff known-09).
	ErrMembershipAuthorityRequired = newPermissionSentinel("roles.assign is required at this membership's project to transition it")

	// ErrMachineStateConflict is returned by ClassifyMachineIdentity when it
	// loses a race against a concurrent TransitionMachineIdentity call on the
	// same machine identity — the row's persisted state moved away from the
	// value this call observed between its read and its conditional write
	// (storage.Storage.TransitionMachineIdentityState). #G42: mirrors
	// ErrUserActiveStateConflict — the caller must retry against the current
	// state, not silently clobber (or be clobbered by) the state transition.
	ErrMachineStateConflict = errors.New("machine identity's state changed concurrently")

	// ErrConnectDisabled is returned by the Keyorix Connect (ADR-043) methods when
	// no external-store connector is configured.
	ErrConnectDisabled = errors.New("keyorix connect is not enabled")

	// ErrConnectUnknownConnector is returned when a caller (or a per-reference
	// grant) names a connector that isn't configured.
	ErrConnectUnknownConnector = errors.New("unknown connector")

	// ErrConnectRoleRequired is returned by CreateConnectRefGrant when roleID is 0.
	ErrConnectRoleRequired = errors.New("a role is required for a connect ref-grant")

	// ErrConnectRefGrantAgainstPlatformConnector is returned by
	// CreateConnectRefGrant (#1479) when connectorName is platform-scoped
	// (ADR-082 §B). A platform connector's ownership check is a TERMINAL deny in
	// ReadFederatedSecret — a caller who lacks connect.platform.use never falls
	// through to ConnectRefGrant delegation, deliberately (see
	// connectOwnershipSatisfied and connectDenyReasonPlatformPermissionDenied).
	// A grant created against one would be accepted, listed, and never once
	// consulted by any read — dead configuration that looks live. Refused at
	// creation, matching the sibling "connector must be configured" check one
	// line above it.
	ErrConnectRefGrantAgainstPlatformConnector = errors.New("connector is platform-scoped; platform connectors are a terminal deny under ADR-082 and a ref-grant against one would never take effect")

	// ErrConnectRefNotPermitted is returned by ReadFederatedSecret when the
	// per-reference RBAC policy (ADR-045) denies the read. These four Connect
	// sentinels exist so the HTTP layer (isSafeConnectError) can classify its own
	// deliberately-crafted, safe error text via errors.Is instead of a
	// strings.Contains substring match against err.Error() — the ref itself is
	// caller-controlled and, if echoed back by an upstream connector's own error
	// text, could otherwise spoof a substring match and let raw upstream error
	// detail pass through unsanitized (backlog #116).
	// It is an authorization refusal: it also matches ErrPermissionDenied.
	ErrConnectRefNotPermitted = newPermissionSentinel("is not permitted for your roles on connector")

	// ErrAuditCheckpointRefused is returned by WriteAuditCheckpoint (via
	// writeAuditCheckpointLocked) whenever it declines to sign a checkpoint: the
	// chain doesn't verify, a prior checkpoint proves a truncation, a prior
	// checkpoint's signature was tampered with, or the chain sits below the
	// certified high-water mark. Callers use errors.Is against this sentinel to
	// distinguish this expected, safe-to-surface precondition failure from an
	// unclassified storage/internal error, instead of substring-matching
	// err.Error() (which the dynamic %s/%d detail appended to each of these
	// errors would make spoofable by anything that can influence that detail).
	ErrAuditCheckpointRefused = errors.New("refusing to checkpoint")

	// ErrMachinePrivilegeCeilingDenied is returned by requireMachinePrivilegeCeiling
	// (MACH-001) when a non-admin actor tries to issue a token for a machine identity
	// that holds admin-tier roles — the token would inherit those roles, so issuing
	// one is equivalent to granting the actor administrative authority. Callers use
	// errors.Is against this sentinel (server/grpc/services.mapMachineError) instead
	// of substring-matching err.Error(), so this deliberate, terminal authorization
	// denial is classified as codes.PermissionDenied rather than falling through to
	// codes.Internal and being mistaken by clients/monitoring for a transient failure.
	// Deliberately worded without "permission"/"denied"/etc so it can't accidentally
	// satisfy mapMachineError's substring switch and mask a reliance on errors.Is.
	ErrMachinePrivilegeCeilingDenied = newPermissionSentinel("machine identity privilege ceiling exceeded")
)
