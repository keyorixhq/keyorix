// invitations.go — project invitations + access requests (ADR-024).
//
// Two related onboarding flows:
//
//   - Invitations: an admin invites an email to a project with an intended role.
//     State: pending → accepted / revoked / expired. The email/setup-link
//     consumption (accept) is implemented in setup_consume.go
//     (completeInvitationAccept); this tracks the pending invite so it can be
//     listed, revoked, and aged out.
//   - Access requests: a user asks for a role in a project. State: pending →
//     approved / rejected / withdrawn / expired. Approval grants the (possibly
//     adjusted) role at the project scope. No auto-approval.
//
// Every transition is audited. TTLs: invitations 14 days, access requests 7 days.
package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"time"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// Invitation states.
const (
	InvitationPending  = "pending"
	InvitationAccepted = "accepted"
	InvitationRevoked  = "revoked"
	InvitationExpired  = "expired"
)

// Access request states.
const (
	AccessRequestPending   = "pending"
	AccessRequestApproved  = "approved"
	AccessRequestRejected  = "rejected"
	AccessRequestWithdrawn = "withdrawn"
	AccessRequestExpired   = "expired"
)

// TTLs (ADR-024).
const (
	invitationTTL    = 14 * 24 * time.Hour
	accessRequestTTL = 7 * 24 * time.Hour

	eventInvitationRaceRevokeFailed = "invitation.accept_race_revoke_failed" // #nosec G101 -- audit event type, not a credential
)

// ── Invitations ────────────────────────────────────────────────────────────

// requireAuthorityForRole (REMOVED, FIX-1): used to refuse a role GRANT only
// when the role's NAME matched the fixed canonical admin-tier list
// (super_admin/admin/system_admin/project_admin), doing nothing for any other
// role regardless of what permissions it actually bundled. A custom role
// bundling real permissions under a non-canonical name passed this check
// unconditionally on 9 entry points (AssignRoleToGroup, AssignGroupRoleWithExpiry,
// AssignMachineRole, AddUserToGroup, CreateUserWithAssignments, InviteToProject/
// InviteGlobal, ApproveAccessRequestWithExpiry, TransitionMembership, plus the
// /system proxy re-derivations), letting a low-privilege actor mint an
// arbitrary permission-rich role via any of them. All 9 (plus the proxy layer)
// now call requireGranterHoldsRolePermissions instead — the same mechanism
// AssignUserRole/AssignUserRoleWithExpiry already used, deriving the ceiling
// from the role's real bundled permissions, not its name.

// RequireAdminAuthorityAt exports requireAdminAuthorityAt for the /system proxy
// layer (server/http/handlers), which cannot call unexported KeyorixCore methods
// across the package boundary. Used to re-derive, at the hub, the SAME ceiling
// InviteToProject/InviteGlobal/ApproveSecretAccessRequest/DeleteSoDPolicy-shaped
// core methods already enforce locally on a downstream node before relaying a
// state change here -- the #1542 shape, closed the same way
// TransitionMachineIdentityStateProxy's core.IsValidMachineTransition
// re-derivation was.
func (c *KeyorixCore) RequireAdminAuthorityAt(ctx context.Context, actorID, projectID uint) error {
	return c.requireAdminAuthorityAt(ctx, actorID, projectID)
}

// RequireGranterHoldsRolePermissions exports requireGranterHoldsRolePermissions
// for the /system proxy layer, for the same reason as RequireAdminAuthorityAt
// above -- re-deriving, at the hub, the escalation-by-proxy grant ceiling a
// matching core method already enforces locally on a downstream node before
// relaying a state change here.
func (c *KeyorixCore) RequireGranterHoldsRolePermissions(ctx context.Context, actorID, roleID uint, scope Scope, actorIsMachine bool) error {
	return c.requireGranterHoldsRolePermissions(ctx, actorID, roleID, scope, actorIsMachine)
}

// errAdminAuthorityRequired is requireAdminAuthorityAt's (and
// requireAccessRequestAuthorityAt's) refusal when the actor resolved fine but holds
// no admin role. A failure to resolve the actor's roles is a different error, so a
// caller that hides the refusal (ApproveSecretAccessRequest) can still let a
// storage failure through as one. It is a typed refusal (#5313): it matches
// ErrPermissionDenied, so a transport that surfaces it answers 403 /
// PermissionDenied, not 500 / Internal; callers still compare it by identity.
var errAdminAuthorityRequired = newPermissionSentinel("admin authority is required")

// requireAdminAuthorityAt refuses unless actorID holds an admin role (adminRoleNames)
// directly assigned at the given project scope (0 = global). The shared primitive
// behind requireAuthorityForRole (gating a role GRANT) and any other action that
// carries equivalent risk without being a role grant per se — e.g. binding a
// rotation backend to a secret (#90): the backend often carries org-wide admin
// credentials, so the same escalation-by-proxy ceiling applies.
func (c *KeyorixCore) requireAdminAuthorityAt(ctx context.Context, actorID, projectID uint) error {
	ids, err := c.scopedRoleIDs(ctx, actorID, storage.Scope{ProjectID: projectID})
	if err != nil {
		return fmt.Errorf("failed to resolve actor authority: %w", err)
	}
	containsAdmin, err := c.roleSetContainsAdmin(ctx, ids)
	if err != nil {
		return fmt.Errorf("failed to resolve actor authority: %w", err)
	}
	if !containsAdmin {
		return errAdminAuthorityRequired
	}
	return nil
}

// buildProjectInvite validates email/role/the inviter's escalation-by-proxy
// ceiling and constructs (but does NOT persist) the ProjectInvitation row for
// InviteToProject/InviteToProjectWithLink -- split out so the WithLink variant
// can run every check up front, before anything is written, and only then
// decide whether the actual create needs to be atomic with a setup-token mint
// (#2444 coordinator follow-up).
// Returns the possibly-WithSelfMachineGranter-tagged ctx too: the tag is
// applied AFTER GetRoleByName (matching this function's pre-refactor order
// exactly, which existing mocked tests assert on precisely), so the caller
// must use the RETURNED ctx, not its own original one, for anything after
// this call (persistInvitation's audit closure, provisionInvitationSetupLink).
func (c *KeyorixCore) buildProjectInvite(ctx context.Context, projectID uint, email, role string, invitedBy, invitedByMachineID uint) (context.Context, *models.ProjectInvitation, error) {
	if projectID == 0 || email == "" || role == "" {
		return ctx, nil, fmt.Errorf("project ID, email, and role are required")
	}
	if !c.domainAllowed(email) {
		return ctx, nil, fmt.Errorf("email domain is not on the allowlist")
	}
	inviteRole, err := c.storage.GetRoleByName(ctx, role)
	if err != nil {
		return ctx, nil, fmt.Errorf("unknown role %q: %w", role, err)
	}
	// #3546 Phase 2: refuse at invite time what the grant at accept time would
	// refuse (an install-wide role offered on one project).
	if err := c.requireScopeValidForRoleModel(ctx, inviteRole, Scope{ProjectID: projectID}); err != nil {
		return ctx, nil, err
	}
	if invitedByMachineID != 0 {
		ctx = WithSelfMachineGranter(ctx, invitedByMachineID)
	}
	// Escalation-by-proxy guard: the inviter must already hold every permission the
	// invited role bundles (parallel to the access-request ceiling), not merely an
	// admin-tier role name.
	if err := c.requireGranterHoldsRolePermissions(ctx, invitedBy, inviteRole.ID, Scope{ProjectID: projectID}, invitedByMachineID != 0); err != nil {
		return ctx, nil, err
	}
	now := c.now().UTC()
	expires := now.Add(invitationTTL)
	return ctx, &models.ProjectInvitation{
		ProjectID:                  projectID,
		Email:                      email,
		Role:                       role,
		State:                      InvitationPending,
		InvitedBy:                  invitedBy,
		InvitedByMachineIdentityID: invitedByMachineID,
		// Snapshot the install validation mode (ADR-022) so acceptance honours the
		// mode in force at invite time, not whatever it changes to later.
		ValidationModeAtInvite: c.validationMode(),
		ExpiresAt:              &expires,
		CreatedAt:              now,
	}, nil
}

// persistInvitation commits inv (built by buildProjectInvite/buildGlobalInvite,
// not yet persisted) and runs auditFn with the committed row. Shared by the
// standalone InviteToProject/InviteGlobal and by provisionInvitationSetupLink's
// benign early-exit paths (base_url unset, throttled) below, which must keep
// creating the invitation immediately and unconditionally -- those are
// config/rate-limit conditions, not storage faults, so there is nothing to
// roll back and the existing "caller can resend" contract stays intact. A
// throttle whose count query FAILED (ErrResendThrottleUnverifiable) is a
// storage fault, not a rate-limit verdict, and does not take this path (#2599).
//
// AUDIT-TX-3: an invitation is an offer of access, so it is grant-shaped: the
// invitation.created row (auditFn) commits with the invitation or not at all.
func (c *KeyorixCore) persistInvitation(ctx context.Context, inv *models.ProjectInvitation, auditFn func(auditTarget, *models.ProjectInvitation)) (*models.ProjectInvitation, error) {
	var created *models.ProjectInvitation
	if err := c.withAuditedMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
		var cerr error
		if created, cerr = tx.CreateProjectInvitation(ctx, inv); cerr != nil {
			return cerr
		}
		auditFn(tgt, created)
		return nil
	}); err != nil {
		return nil, fmt.Errorf("failed to create invitation: %w", err)
	}
	return created, nil
}

// createInvitationWithSetupTokenAtomically commits inv and mints its setup
// token (supersede+create) in ONE outer transaction (#2444 coordinator
// follow-up): a genuine storage fault in the mint step must roll the
// invitation insert back too, not leave an orphan pending invitation with no
// working link and no superseded-token side effect that could also block a
// resend via a duplicate-pending check. mintSetupTokenOn's own WithTransaction
// nests as a SAVEPOINT inside this one (see its doc comment), so the two
// writes genuinely commit or roll back together.
// invCtx (possibly WithSelfMachineGranter-tagged, see buildProjectInvite/
// buildGlobalInvite) is used ONLY for the invitation insert, matching
// pre-refactor behavior exactly; the mint step keeps using the caller's
// original, untagged ctx (the same one IssueSetupToken was always called
// with from this flow).
//
// AUDIT-TX-3: auditFn (the invitation.created row) and, since
// AUDIT-DISCLOSURE-NOV-1, the setup_token.issued row are the last statements of
// this same transaction (fail closed): no link is delivered for a token whose
// issuance was not recorded.
func (c *KeyorixCore) createInvitationWithSetupTokenAtomically(ctx, invCtx context.Context, inv *models.ProjectInvitation, auditFn func(auditTarget, *models.ProjectInvitation), req IssueSetupTokenRequest) (*models.ProjectInvitation, *IssueSetupTokenResult, error) {
	var created *models.ProjectInvitation
	var issued *IssueSetupTokenResult
	err := c.withAuditedMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
		var cerr error
		created, cerr = tx.CreateProjectInvitation(invCtx, inv)
		if cerr != nil {
			return cerr
		}
		req.InvitationID = &created.ID
		if issued, cerr = c.mintSetupTokenOn(ctx, tx, req); cerr != nil {
			return cerr
		}
		auditFn(tgt, created)
		c.auditSetupTokenIssuedOn(ctx, tgt, req, issued.Token)
		return nil
	})
	if err != nil {
		// mintSetupTokenOn already wraps a genuine mint-step failure with
		// ErrSetupTokenIssuanceFailed; a CreateProjectInvitation failure (rarer,
		// e.g. a storage error on the insert itself) reaches here unwrapped --
		// wrap it the same way, since either case means the SAME thing to every
		// caller: nothing committed, fail closed.
		if !errors.Is(err, ErrSetupTokenIssuanceFailed) {
			err = fmt.Errorf("%w: %w", ErrSetupTokenIssuanceFailed, err)
		}
		return nil, nil, fmt.Errorf("%s: %w", i18n.T("ErrorStorageFailed", nil), err)
	}
	return created, issued, nil
}

// provisionInvitationSetupLink is InviteToProjectWithLink/InviteGlobalWithLink's
// shared body: it mirrors provisionSetupLink's base_url/throttle/deliver
// sequence, but creates inv together with the setup token's supersede+create
// as one atomic unit via createInvitationWithSetupTokenAtomically (#2444
// coordinator follow-up) instead of minting against an already-committed
// invitation. inv must not be persisted yet (callers build it via
// buildProjectInvite/buildGlobalInvite, which also return invCtx -- pass that
// through here unchanged; every OTHER step keeps using the plain ctx callers
// already passed to provisionSetupLink/IssueSetupToken pre-refactor). The
// base_url-unset and throttled cases are UNCHANGED from before this fix:
// neither is a storage fault, the invitation is still created and committed
// immediately via persistInvitation, and the caller can fix config/wait and
// resend -- only the actual mint attempt needs atomicity with the invitation
// insert. The one throttle outcome that is NOT benign is a failed count query
// (ErrResendThrottleUnverifiable): that is a storage fault like a failed mint,
// so it persists nothing and returns a nil invitation (#2599). Before, it
// committed the invitation with no setup token and the HTTP layer reported 201
// -- a state no fault-free run reaches. The throttle still fails closed: no
// link is issued either way.
func (c *KeyorixCore) provisionInvitationSetupLink(ctx, invCtx context.Context, inv *models.ProjectInvitation, auditFn func(auditTarget, *models.ProjectInvitation), req IssueSetupTokenRequest, displayName, assignmentSummary string) (*models.ProjectInvitation, *ProvisionSetupResult, error) {
	if c.setupBaseURL == "" {
		created, err := c.persistInvitation(invCtx, inv, auditFn)
		if err != nil {
			return nil, nil, err
		}
		return created, nil, fmt.Errorf("%s: %w", i18n.T("ErrorValidation", nil), ErrSetupBaseURLRequired)
	}

	c.setupResendMu.Lock()
	if err := c.checkResendThrottle(ctx, req.Purpose, req.SubjectEmail); err != nil {
		c.setupResendMu.Unlock()
		if errors.Is(err, ErrResendThrottleUnverifiable) {
			return nil, nil, err
		}
		created, cerr := c.persistInvitation(invCtx, inv, auditFn)
		if cerr != nil {
			return nil, nil, cerr
		}
		return created, nil, err
	}
	created, issued, err := c.createInvitationWithSetupTokenAtomically(ctx, invCtx, inv, auditFn, req)
	c.setupResendMu.Unlock()
	if err != nil {
		return nil, nil, err
	}

	prov, err := c.deliverSetupLink(ctx, issued, req, displayName, assignmentSummary)
	if err != nil {
		return created, nil, err
	}
	return created, prov, nil
}

// InviteToProject creates a pending invitation for an email to a project with an
// intended role. It snapshots the current validation mode and sets a 14-day TTL.
func (c *KeyorixCore) InviteToProject(ctx context.Context, projectID uint, email, role string, invitedBy, invitedByMachineID uint) (*models.ProjectInvitation, error) {
	ctx, inv, err := c.buildProjectInvite(ctx, projectID, email, role, invitedBy, invitedByMachineID)
	if err != nil {
		return nil, err
	}
	return c.persistInvitation(ctx, inv, func(tgt auditTarget, _ *models.ProjectInvitation) {
		c.auditProjectScopedOn(ctx, tgt, "invitation.created", invitedBy, projectID,
			fmt.Sprintf("invited %s to project %d as %s", email, projectID, role))
	})
}

// InviteToProjectWithLink creates an invitation and provisions its accept link
// (ADR-028): an invitation_accept setup token bound to the invitation, delivered via
// the configured channel. Returns the invitation and the delivery outcome. If
// provisioning fails (e.g. base_url unset, or the resend throttle below), the
// invitation still exists and is returned with a nil result and the error, so the
// caller can resend rather than losing the invite. A storage fault (the mint
// step, or the throttle's own count query) instead persists nothing and returns
// a nil invitation (#2444, #2599).
//
// The link provisioning is throttled per (purpose, email) via
// provisionSetupLinkThrottled — the same control ResendInvitationLink uses (#183) —
// rather than the unthrottled provisionSetupLink an earlier version called directly.
// Without this, a principal holding only project-scoped roles.assign could loop-call
// this endpoint for the same target email to fire unbounded real SMTP sends from the
// operator's mail relay (#345); reusing the existing (purpose, email) key rather than
// adding an actor or per-invitation dimension keeps initial invites and resends of the
// same target subject to one combined rate, matching how ResendInvitationLink already
// treats every pending invite to the same email as one throttled subject.
//
// The SEPARATE pre-issuance supersede (IssueSetupToken's "kill the old link" step) is,
// unlike the throttle above, scoped to THIS project via SupersedeProjectID
// (CORE-INVITATIONS-003): without it, any admin holding roles.assign in some unrelated
// project B could invite the same target email to project B and, as a side effect,
// silently invalidate project A's still-pending invite link — a cross-project
// interference project B's admin has no authority to cause and no visibility into.
// Scoping the supersede (but deliberately NOT the throttle, which stays per (purpose,
// email) globally — see above) preserves the SMTP-abuse ceiling while eliminating that
// cross-project side effect. A genuine same-project resend/re-invite still supersedes
// the prior pending invite for that project, exactly as before.
func (c *KeyorixCore) InviteToProjectWithLink(ctx context.Context, projectID uint, email, role string, invitedBy, invitedByMachineID uint) (*models.ProjectInvitation, *ProvisionSetupResult, error) {
	if err := c.requireActorActive(ctx, invitedBy); err != nil { // #4159
		return nil, nil, err
	}
	invCtx, inv, err := c.buildProjectInvite(ctx, projectID, email, role, invitedBy, invitedByMachineID)
	if err != nil {
		return nil, nil, err
	}
	auditFn := func(tgt auditTarget, _ *models.ProjectInvitation) {
		c.auditProjectScopedOn(invCtx, tgt, "invitation.created", invitedBy, projectID,
			fmt.Sprintf("invited %s to project %d as %s", email, projectID, role))
	}
	return c.provisionInvitationSetupLink(ctx, invCtx, inv, auditFn, IssueSetupTokenRequest{
		Purpose:                    SetupPurposeInvitationAccept,
		SubjectEmail:               email,
		CreatedBy:                  invitedBy,
		CreatedByMachineIdentityID: invitedByMachineID,
		SupersedeProjectID:         &projectID,
	}, "", fmt.Sprintf("%s on project %d", role, projectID))
}

// InviteGlobal creates a non-project-scoped invitation (ProjectID 0) that, on
// accept, grants a system role plus a set of project assignments in one go — the
// invitation analogue of CreateUserWithAssignments (ADR-024/028). The system role
// and every assignment (project + role) are validated and deduped up front, so
// acceptance can't later fail on an unknown role or project. The per-project
// grants are snapshotted as JSON on the invitation.
func (c *KeyorixCore) InviteGlobal(ctx context.Context, email, systemRole string, assignments []ProjectAssignment, invitedBy, invitedByMachineID uint) (*models.ProjectInvitation, error) {
	ctx, inv, sysRole, clean, err := c.buildGlobalInvite(ctx, email, systemRole, assignments, invitedBy, invitedByMachineID)
	if err != nil {
		return nil, err
	}
	return c.persistInvitation(ctx, inv, func(tgt auditTarget, _ *models.ProjectInvitation) {
		c.auditProjectScopedOn(ctx, tgt, "invitation.created", invitedBy, 0,
			fmt.Sprintf("invited %s globally as %s with %d project assignment(s)", email, sysRole, len(clean)))
	})
}

// buildGlobalInvite validates email/system role/every project assignment's
// escalation-by-proxy ceiling and constructs (but does NOT persist) the
// ProjectInvitation row for InviteGlobal/InviteGlobalWithLink -- split out for
// the same reason as buildProjectInvite above (#2444 coordinator follow-up).
// Returns the possibly-WithSelfMachineGranter-tagged ctx too, for the same
// reason as buildProjectInvite: the tag is applied AFTER the sysRole lookup
// (matching this function's pre-refactor order, which existing mocked tests
// assert on precisely), so the caller must use the RETURNED ctx afterward.
func (c *KeyorixCore) buildGlobalInvite(ctx context.Context, email, systemRole string, assignments []ProjectAssignment, invitedBy, invitedByMachineID uint) (outCtx context.Context, inv *models.ProjectInvitation, sysRole string, clean []ProjectAssignment, err error) { // NOSONAR -- cognitive complexity 20, suppress go:S3776
	if email == "" {
		return ctx, nil, "", nil, fmt.Errorf("email is required")
	}
	if !c.domainAllowed(email) {
		return ctx, nil, "", nil, fmt.Errorf("email domain is not on the allowlist")
	}
	sysRole = systemRole
	if sysRole == "" {
		sysRole = "system_viewer"
	}
	sysRoleModel, err := c.storage.GetRoleByName(ctx, sysRole)
	if err != nil {
		return ctx, nil, "", nil, fmt.Errorf("unknown role %q (system): %w", sysRole, err)
	}
	// #3546: refuse at invite time what AssignUserRole would refuse at accept
	// time (the system role is granted at the global scope).
	if err := c.requireScopeValidForRoleModel(ctx, sysRoleModel, Scope{}); err != nil {
		return ctx, nil, "", nil, err
	}
	if invitedByMachineID != 0 {
		ctx = WithSelfMachineGranter(ctx, invitedByMachineID)
	}
	// Escalation-by-proxy guard (#231), mirroring InviteToProject: a global system
	// role is the most powerful grant this flow can mint, so it needs the ceiling
	// check applied everywhere else — the inviter's real bundled permissions, not
	// just the role's name — at global scope (projectID 0).
	//
	// F6 sweep (2026-09-22): requireGranterHoldsRolePermissions's roles.assign
	// BASELINE deliberately does not apply when systemRole was left empty --
	// see CreateUserWithAssignments' identical comment (users.go) for the full
	// reasoning: a mandatory, non-discretionary default (here, system_viewer)
	// mirrors plain CreateUser's own unconditional auto-assign and is gated by
	// users.write alone, same as this test file's own documented invariant
	// ("inviting the default baseline (no role) is still allowed").
	if systemRole == "" {
		if err := c.requireGranterHoldsRolePermissionsNoBaseline(ctx, invitedBy, sysRoleModel.ID, Scope{}, invitedByMachineID != 0); err != nil {
			return ctx, nil, "", nil, err
		}
	} else if err := c.requireGranterHoldsRolePermissions(ctx, invitedBy, sysRoleModel.ID, Scope{}, invitedByMachineID != 0); err != nil {
		return ctx, nil, "", nil, err
	}

	// Validate + dedup assignments before persisting anything.
	seen := map[uint]bool{}
	clean = make([]ProjectAssignment, 0, len(assignments))
	for _, a := range assignments {
		if a.ProjectID == 0 || a.Role == "" {
			return ctx, nil, "", nil, fmt.Errorf("each project assignment needs a project_id and a role")
		}
		if seen[a.ProjectID] {
			continue
		}
		seen[a.ProjectID] = true
		if _, err := c.storage.GetProject(ctx, a.ProjectID); err != nil {
			return ctx, nil, "", nil, fmt.Errorf("unknown project %d: %w", a.ProjectID, err)
		}
		assignRole, err := c.storage.GetRoleByName(ctx, a.Role)
		if err != nil {
			return ctx, nil, "", nil, fmt.Errorf("unknown role %q: %w", a.Role, err)
		}
		// #3546: refuse at invite time what the accept would refuse (an
		// install-wide role offered on one project), like buildProjectInvite.
		if err := c.requireScopeValidForRoleModel(ctx, assignRole, Scope{ProjectID: a.ProjectID}); err != nil {
			return ctx, nil, "", nil, err
		}
		// Same ceiling check InviteToProject applies to its own role parameter —
		// without this, a non-admin roles.assign holder could bundle a
		// permission-rich project assignment into an otherwise-innocuous global
		// invite.
		if err := c.requireGranterHoldsRolePermissions(ctx, invitedBy, assignRole.ID, Scope{ProjectID: a.ProjectID}, invitedByMachineID != 0); err != nil {
			return ctx, nil, "", nil, err
		}
		clean = append(clean, ProjectAssignment{ProjectID: a.ProjectID, Role: a.Role})
	}
	assignJSON := ""
	if len(clean) > 0 {
		b, err := json.Marshal(clean)
		if err != nil {
			return ctx, nil, "", nil, fmt.Errorf("failed to encode assignments: %w", err)
		}
		assignJSON = string(b)
	}

	now := c.now().UTC()
	expires := now.Add(invitationTTL)
	inv = &models.ProjectInvitation{
		ProjectID:                  0, // global
		Email:                      email,
		Role:                       "",
		State:                      InvitationPending,
		InvitedBy:                  invitedBy,
		InvitedByMachineIdentityID: invitedByMachineID,
		SystemRole:                 sysRole,
		AssignmentsJSON:            assignJSON,
		ValidationModeAtInvite:     c.validationMode(),
		ExpiresAt:                  &expires,
		CreatedAt:                  now,
	}
	return ctx, inv, sysRole, clean, nil
}

// InviteGlobalWithLink creates a global invitation and provisions its accept link
// (ADR-028), mirroring InviteToProjectWithLink. A nil result with a non-nil error
// and a non-nil invitation means the invite exists but the link couldn't be
// delivered (e.g. base_url unset, or the resend throttle) — the caller can resend.
// Throttled per (purpose, email) via provisionSetupLinkThrottled for the same reason
// as InviteToProjectWithLink (#345): the users.write-gated global-invite endpoint is
// otherwise an equally loop-callable unbounded-SMTP vector.
//
// Unlike InviteToProjectWithLink, SupersedeProjectID is intentionally left nil: a
// global invite (ProjectID 0) has no single project to scope the pre-issuance
// supersede to, so it keeps the original (purpose, email)-only scope — it still
// supersedes a prior pending global invite to the same address, and, as before, a
// prior PROJECT-scoped invite to that address (there is no narrower boundary to draw
// here; CORE-INVITATIONS-003 is specifically about project-vs-project interference).
func (c *KeyorixCore) InviteGlobalWithLink(ctx context.Context, email, systemRole string, assignments []ProjectAssignment, invitedBy, invitedByMachineID uint) (*models.ProjectInvitation, *ProvisionSetupResult, error) {
	if err := c.requireActorActive(ctx, invitedBy); err != nil { // #4159
		return nil, nil, err
	}
	// #4161: the route gate (users.write at the GLOBAL scope, POST /invitations) is
	// decided here as well; the escalation-by-proxy ceiling in buildGlobalInvite stays.
	if err := c.requireScopedGate(ctx, invitedBy, permUsersWrite, Scope{}); err != nil {
		return nil, nil, err
	}
	invCtx, inv, sysRole, clean, err := c.buildGlobalInvite(ctx, email, systemRole, assignments, invitedBy, invitedByMachineID)
	if err != nil {
		return nil, nil, err
	}
	auditFn := func(tgt auditTarget, _ *models.ProjectInvitation) {
		c.auditProjectScopedOn(invCtx, tgt, "invitation.created", invitedBy, 0,
			fmt.Sprintf("invited %s globally as %s with %d project assignment(s)", email, sysRole, len(clean)))
	}
	return c.provisionInvitationSetupLink(ctx, invCtx, inv, auditFn, IssueSetupTokenRequest{
		Purpose:                    SetupPurposeInvitationAccept,
		SubjectEmail:               email,
		CreatedBy:                  invitedBy,
		CreatedByMachineIdentityID: invitedByMachineID,
	}, "", fmt.Sprintf("%s + %d project assignment(s)", sysRole, len(assignments)))
}

// applyInvitationGrants materializes an invitation's role grants onto a freshly
// created (accepting) user. A global invite (ADR-024) grants its system role plus
// each project assignment from AssignmentsJSON; a project-scoped invite grants the
// single project role. Everything was validated at invite time, so a failure here
// is a storage error (leaving the invitation pending/resendable), not bad input.
func (c *KeyorixCore) applyInvitationGrants(ctx context.Context, inv *models.ProjectInvitation, userID uint) error { // NOSONAR -- cognitive complexity 22, suppress go:S3776
	// Re-checked here as well as before the account is created: an inviter
	// suspended in between must not have its authority used for the grants (#4507).
	if err := c.requireInviterActive(ctx, inv); err != nil {
		return err
	}
	// A genuine machine inviter (not a /system proxy relay) -- tag ctx so the
	// requireGranterHoldsRolePermissions calls reached via AssignUserRole/
	// inviteMemberWithMode below check ITS real permissions instead of
	// unconditionally refusing. This ctx is freshly built by the accept-time
	// caller (completeInvitationAccept), so it does not already carry the tag
	// InviteToProject/InviteGlobal set at invite time.
	if inv.InvitedByMachineIdentityID != 0 {
		ctx = WithSelfMachineGranter(ctx, inv.InvitedByMachineIdentityID)
	}
	// Global invite: system role + multi-project assignments.
	if inv.SystemRole != "" || inv.AssignmentsJSON != "" {
		if inv.SystemRole != "" {
			role, err := c.storage.GetRoleByName(ctx, inv.SystemRole)
			if err != nil {
				return fmt.Errorf("unknown system role %q: %w", inv.SystemRole, err)
			}
			// Routed through the audited wrapper — this is the moment of privilege
			// grant for a global invitation (up to and including super_admin), which
			// previously left zero trace of any kind (#299). Attributed to the inviter,
			// consistent with the per-project assignment grants below.
			if err := c.AssignUserRole(ctx, inv.InvitedBy, userID, role.ID, Scope{ProjectID: 0}, inv.InvitedByMachineIdentityID != 0); err != nil {
				return fmt.Errorf("failed to grant system role: %w", err)
			}
		}
		if inv.AssignmentsJSON != "" {
			var assignments []ProjectAssignment
			if err := json.Unmarshal([]byte(inv.AssignmentsJSON), &assignments); err != nil {
				return fmt.Errorf("failed to decode assignments: %w", err)
			}
			for _, a := range assignments {
				if _, err := c.inviteMemberWithMode(ctx, a.ProjectID, userID, a.Role, inv.InvitedBy, inv.InvitedByMachineIdentityID, inv.ValidationModeAtInvite, false); err != nil {
					return err
				}
			}
		}
		return nil
	}
	// Project-scoped invite: single project membership.
	_, err := c.inviteMemberWithMode(ctx, inv.ProjectID, userID, inv.Role, inv.InvitedBy, inv.InvitedByMachineIdentityID, inv.ValidationModeAtInvite, false)
	return err
}

// requireInviterActive refuses accepting an invitation whose human inviter is no
// longer active (#4507). The grants are made from the inviter's authority, and the
// invitee consumes an unauthenticated setup link, so no transport check covers the
// inviter: the account-state check on InviteMember/AssignUserRole is not reached by
// inviteMemberWithMode, which accept-time grants call directly. A machine inviter
// is skipped, as in requireActorActive.
func (c *KeyorixCore) requireInviterActive(ctx context.Context, inv *models.ProjectInvitation) error {
	return c.requireActorActive(ctx, humanActorID(inv.InvitedBy, inv.InvitedByMachineIdentityID != 0))
}

// invitationGrantScopes lists the (role name, scope) grants applyInvitationGrants
// would make for inv, in the same shape: a global invite's system role at the
// global scope plus each assignment at its project, or a project invite's role
// at its project.
func invitationGrantScopes(inv *models.ProjectInvitation) ([]invitationGrant, error) {
	if inv.SystemRole == "" && inv.AssignmentsJSON == "" {
		return []invitationGrant{{role: inv.Role, scope: Scope{ProjectID: inv.ProjectID}}}, nil
	}
	var out []invitationGrant
	if inv.SystemRole != "" {
		out = append(out, invitationGrant{role: inv.SystemRole, scope: Scope{}})
	}
	if inv.AssignmentsJSON != "" {
		var assignments []ProjectAssignment
		if err := json.Unmarshal([]byte(inv.AssignmentsJSON), &assignments); err != nil {
			return nil, fmt.Errorf("failed to decode assignments: %w", err)
		}
		for _, a := range assignments {
			out = append(out, invitationGrant{role: a.Role, scope: Scope{ProjectID: a.ProjectID}})
		}
	}
	return out, nil
}

type invitationGrant struct {
	role  string
	scope Scope
}

// requireInvitationGrantScopesValid refuses an invitation any of whose grants
// the role-scope check would refuse (#3546), before anything is written. An
// unknown role or an undecodable assignment list is left to
// applyInvitationGrants, which reports it as it always has.
func (c *KeyorixCore) requireInvitationGrantScopesValid(ctx context.Context, inv *models.ProjectInvitation) error {
	grants, err := invitationGrantScopes(inv)
	if err != nil {
		return nil //nolint:nilerr // applyInvitationGrants reports the decode error
	}
	for _, g := range grants {
		role, err := c.storage.GetRoleByName(ctx, g.role)
		if err != nil {
			if isPositiveNotFound(err) {
				continue // applyInvitationGrants reports the unknown role
			}
			// #3988 sibling: a failed read is not an unknown role. Skipping it
			// would let applyInvitationGrants' own read succeed and grant at a
			// scope this check never saw.
			return classifyReadError(err, "role not found")
		}
		if err := c.requireScopeValidForRoleModel(ctx, role, g.scope); err != nil {
			return fmt.Errorf("invitation %d can no longer be accepted, ask the inviter for a new one: %w", inv.ID, err)
		}
	}
	return nil
}

// revokeInvitationGrants best-effort undoes applyInvitationGrants for userID. Used
// exclusively by completeInvitationAccept when it discovers, only after granting,
// that the invitation was concurrently revoked (#412): the conditional
// UpdateProjectInvitation write that would flip the row to accepted lost the race,
// so whatever was just granted must not be left standing behind an invitation that
// no longer reads as accepted. actorID 0 attributes the reversal to the system
// (mirroring applyInvitationGrants' own actorID-0-eligible AssignUserRole/
// inviteMemberWithMode calls), and every removal is independently best-effort — a
// failure on one project assignment must not stop the others from being reverted.
// Errors are audited, not returned or retried: the caller is already on a fail-closed
// path and a partial rollback is strictly better than leaving every grant live.
//
// Also used when the accept fails part-way through applyInvitationGrants
// (abandonInvitationAccept), so a grant that was never made is skipped, not reported:
// a project the user is not a member of (ErrNotProjectMember), a system role they do
// not hold. complete is false when any grant that was made could not be reverted.
func (c *KeyorixCore) revokeInvitationGrants(ctx context.Context, inv *models.ProjectInvitation, userID uint) (complete bool) {
	if inv.SystemRole != "" || inv.AssignmentsJSON != "" {
		sys := c.revokeSystemRoleGrant(ctx, inv, userID)
		return c.revokeAssignmentGrants(ctx, inv, userID) && sys
	}
	// Project-scoped invite: revert the single project membership/role.
	if err := c.RemoveProjectMember(ctx, 0, inv.ProjectID, userID); err != nil && !errors.Is(err, ErrNotProjectMember) {
		log.Printf("SECURITY: invitation %d: failed to revert project role %q granted to user %d: %v", inv.ID, inv.Role, userID, err)
		c.auditProjectScopedFailed(ctx, eventInvitationRaceRevokeFailed, userID, inv.ProjectID,
			fmt.Sprintf("failed to revert project role %q granted to user %d by invitation %d — MANUAL CLEANUP REQUIRED", inv.Role, userID, inv.ID))
		return false
	}
	return c.revokeInvitationMembershipRow(ctx, inv, inv.ProjectID, userID)
}

// revokeInvitationMembershipRow moves the membership row the invitation's grant
// created for userID in projectID to revoked, when one is still live.
// RemoveProjectMember removes the role grants only, and inviteMemberWithMode
// revokes its own row only when the role grant RETURNS an error: a grant that
// panicked, a create that committed then reported an error, or a grant that fully
// succeeded before a later step failed all left an `active` membership with no
// grant behind it, listed as a member of the project (#4409/#4410 sweep).
// Read and revert run under membershipLockKey, the lock every membership
// transition takes, through revertFailedActivation (the fromState CAS that
// inviteMemberWithMode's own revert uses), so a concurrent transition cannot
// land between them. complete is false (audited, MANUAL CLEANUP REQUIRED) when a
// live row could not be revoked.
func (c *KeyorixCore) revokeInvitationMembershipRow(ctx context.Context, inv *models.ProjectInvitation, projectID, userID uint) (complete bool) {
	fail := func(err error) bool {
		log.Printf("SECURITY: invitation %d: failed to revoke the membership of user %d in project %d: %v", inv.ID, userID, projectID, err)
		c.auditProjectScopedFailed(ctx, eventInvitationRaceRevokeFailed, userID, projectID,
			fmt.Sprintf("failed to revoke the membership of user %d in project %d made by invitation %d — MANUAL CLEANUP REQUIRED", userID, projectID, inv.ID))
		return false
	}
	complete = true
	settleRevert := func() {}
	err := c.storage.WithNamedLock(ctx, membershipLockKey(projectID, userID), func(ctx context.Context) error {
		m, err := c.storage.GetActiveProjectMembership(ctx, projectID, userID)
		if err != nil {
			if isPositiveNotFound(err) {
				return nil // never created, or already revoked
			}
			return err
		}
		revokedAt := c.now()
		// revertFailedActivation audits its own failure (MANUAL CLEANUP REQUIRED)
		// and reports nothing, so the outcome is read back under the same lock.
		settleRevert = c.revertFailedActivation(ctx, m, MembershipRevoked,
			membershipStamps{ActivatedAt: m.ActivatedAt, RevokedAt: &revokedAt})
		if _, err := c.storage.GetActiveProjectMembership(ctx, projectID, userID); err == nil {
			complete = false // still live
		} else if !isPositiveNotFound(err) {
			return err
		}
		return nil
	})
	settleRevert() // the owed row, after the membership lock (F6)
	if err != nil {
		return fail(err)
	}
	return complete
}

func (c *KeyorixCore) revokeSystemRoleGrant(ctx context.Context, inv *models.ProjectInvitation, userID uint) bool {
	if inv.SystemRole == "" {
		return true
	}
	fail := func(err error) bool {
		log.Printf("SECURITY: invitation %d: failed to revert system role %q granted to user %d: %v", inv.ID, inv.SystemRole, userID, err)
		c.auditProjectScopedFailed(ctx, eventInvitationRaceRevokeFailed, userID, 0,
			fmt.Sprintf("failed to revert system role %q granted to user %d by invitation %d — MANUAL CLEANUP REQUIRED", inv.SystemRole, userID, inv.ID))
		return false
	}
	role, err := c.storage.GetRoleByName(ctx, inv.SystemRole)
	if err != nil {
		return fail(err)
	}
	held, err := c.storage.GetUserRoleIDsExact(ctx, userID, storage.Scope{})
	if err != nil {
		return fail(err)
	}
	if !slices.Contains(held, role.ID) {
		return true // never granted
	}
	if err := c.RemoveUserRole(ctx, 0, userID, role.ID, Scope{ProjectID: 0}); err != nil {
		return fail(err)
	}
	return true
}

func (c *KeyorixCore) revokeAssignmentGrants(ctx context.Context, inv *models.ProjectInvitation, userID uint) bool {
	if inv.AssignmentsJSON == "" {
		return true
	}
	var assignments []ProjectAssignment
	if err := json.Unmarshal([]byte(inv.AssignmentsJSON), &assignments); err != nil {
		return true // applyInvitationGrants refused the same decode before granting any
	}
	complete := true
	for _, a := range assignments {
		if err := c.RemoveProjectMember(ctx, 0, a.ProjectID, userID); err != nil && !errors.Is(err, ErrNotProjectMember) {
			log.Printf("SECURITY: invitation %d: failed to revert project assignment %q (project %d) granted to user %d: %v", inv.ID, a.Role, a.ProjectID, userID, err)
			c.auditProjectScopedFailed(ctx, eventInvitationRaceRevokeFailed, userID, a.ProjectID,
				fmt.Sprintf("failed to revert project assignment %q granted to user %d by invitation %d — MANUAL CLEANUP REQUIRED", a.Role, userID, inv.ID))
			complete = false
			continue
		}
		if !c.revokeInvitationMembershipRow(ctx, inv, a.ProjectID, userID) {
			complete = false
		}
	}
	return complete
}

// ResendInvitationLink reissues the accept link for a still-pending invitation
// (superseding the prior token) and re-delivers it. Throttled per ADR-028. The
// caller is already verified to be authorized within projectID (below), and the
// supersede itself is scoped to that same project (CORE-INVITATIONS-003) — a resend
// here can only ever kill this project's own prior link for the address.
func (c *KeyorixCore) ResendInvitationLink(ctx context.Context, projectID, invitationID, actorID uint) (*ProvisionSetupResult, error) {
	inv, err := c.storage.GetProjectInvitation(ctx, invitationID)
	if err != nil {
		return nil, classifyReadError(err, "invitation not found")
	}
	// The caller is authorized within projectID; an invitation in another project
	// must not be resendable through it (cross-project guard).
	if inv.ProjectID != projectID {
		return nil, fmt.Errorf("invitation not found")
	}
	// Lazy-expire an overdue invite so a resend can't revive a dead one. Best-effort:
	// if the conditional write loses to a concurrent transition (accept/revoke), that
	// transition is authoritative and the state check below still refuses the resend.
	if inv.State == InvitationPending && inv.ExpiresAt != nil && c.now().After(*inv.ExpiresAt) {
		inv.State = InvitationExpired
		_, _ = c.storage.UpdateProjectInvitation(ctx, inv)
	}
	if inv.State != InvitationPending {
		return nil, fmt.Errorf("only a pending invitation can be resent (state is %s)", inv.State)
	}
	return c.provisionSetupLinkThrottled(ctx, IssueSetupTokenRequest{
		Purpose:            SetupPurposeInvitationAccept,
		SubjectEmail:       inv.Email,
		InvitationID:       &inv.ID,
		CreatedBy:          actorID,
		SupersedeProjectID: &inv.ProjectID,
	}, "", fmt.Sprintf("%s on project %d", inv.Role, inv.ProjectID))
}

// ListProjectInvitations returns a project's invitations, marking any pending
// invite past its TTL as expired (lazily, on read).
func (c *KeyorixCore) ListProjectInvitations(ctx context.Context, projectID uint) ([]*models.ProjectInvitation, error) {
	rows, err := c.storage.ListProjectInvitations(ctx, projectID)
	if err != nil {
		return nil, err
	}
	now := c.now()
	for _, inv := range rows {
		if inv.State == InvitationPending && inv.ExpiresAt != nil && now.After(*inv.ExpiresAt) {
			inv.State = InvitationExpired
			// Best-effort: if a concurrent accept/revoke already resolved this
			// invitation, that transition is authoritative — the conditional write
			// no-ops here rather than clobbering it, but the row we return this
			// call is still fine to display with the intended lazy-expiry state.
			_, _ = c.storage.UpdateProjectInvitation(ctx, inv)
		}
	}
	return rows, nil
}

// RevokeInvitation cancels a pending invitation.
func (c *KeyorixCore) RevokeInvitation(ctx context.Context, projectID, invitationID, actorID uint) error {
	inv, err := c.storage.GetProjectInvitation(ctx, invitationID)
	if err != nil {
		return classifyReadError(err, "invitation not found")
	}
	if inv.ProjectID != projectID {
		return fmt.Errorf("invitation not found")
	}
	if inv.State != InvitationPending {
		return fmt.Errorf("only a pending invitation can be revoked (state is %s)", inv.State)
	}
	now := c.now()
	inv.State = InvitationRevoked
	inv.RevokedAt = &now
	// AUDIT-TX-3: a revocation: never blocked by the audit log, its row owed from
	// this transaction.
	return c.withOwedAuditMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
		ok, err := tx.UpdateProjectInvitation(ctx, inv)
		if err != nil {
			return fmt.Errorf("failed to revoke invitation: %w", err)
		}
		if !ok {
			// The invitation stopped being pending between the read above and this
			// write — most likely a concurrent accept (completeInvitationAccept) won
			// the race. Refuse rather than silently reporting success while the
			// invitation (and whatever it granted) is left untouched (#412).
			return fmt.Errorf("invitation is no longer pending (it was concurrently accepted or resolved)")
		}
		c.auditProjectScopedOn(ctx, tgt, "invitation.revoked", actorID, inv.ProjectID,
			fmt.Sprintf("revoked invitation %d (%s)", inv.ID, inv.Email))
		return nil
	})
}

// StaleInvitations returns pending invitations older than the cutoff.
func (c *KeyorixCore) StaleInvitations(ctx context.Context, projectID uint, olderThan time.Duration) ([]*models.ProjectInvitation, error) {
	rows, err := c.storage.ListProjectInvitations(ctx, projectID)
	if err != nil {
		return nil, err
	}
	cutoff := c.now().Add(-olderThan)
	var stale []*models.ProjectInvitation
	for _, inv := range rows {
		if inv.State == InvitationPending && inv.CreatedAt.Before(cutoff) {
			stale = append(stale, inv)
		}
	}
	return stale, nil
}

// ── Access requests ──────────────────────────────────────────────────────────

// RequestProjectAccess creates a pending access request for a user to a project.
func (c *KeyorixCore) RequestProjectAccess(ctx context.Context, projectID, userID uint, suggestedRole, reason string) (*models.AccessRequest, error) {
	if err := refuseMachineActor(ctx, userID); err != nil { // #4162
		return nil, err
	}
	// #4159/#4161: the route has no permission gate (any authenticated user may ask
	// for access), so the only decision core has to share with the transports is the
	// account state: a suspended requester is refused at authentication there.
	if err := c.requireActorActive(ctx, userID); err != nil {
		return nil, err
	}
	if projectID == 0 || userID == 0 {
		return nil, fmt.Errorf("project and user IDs are required")
	}
	if suggestedRole != "" {
		if _, err := c.storage.GetRoleByName(ctx, suggestedRole); err != nil {
			return nil, fmt.Errorf("unknown role %q: %w", suggestedRole, err)
		}
	}
	// The target project must exist and be live — GetProject's default soft-delete scope
	// excludes a deleted project, so this also refuses a request against one that has been
	// soft-deleted (#371). Otherwise a request can sit pending against a project an admin
	// believes is gone, waiting to be approved (and go live) whenever it's restored.
	if _, err := c.storage.GetProject(ctx, projectID); err != nil {
		if fault := ReadFault(err); fault != nil {
			return nil, fault
		}
		return nil, fmt.Errorf("project %d not found: %w", projectID, err)
	}
	// #G82: refuse a second pending PROJECT-ROLE request for the SAME (user,
	// project) pair — without this, any authenticated user could call this
	// endpoint in a tight loop and flood the project with an unbounded number
	// of pending AccessRequest rows, each firing its own admin notification
	// (notifyAccessRequested below). Scoped to e.SecretID == nil: a
	// SECRET-scoped request (RequestSecretAccess, classification_gate.go)
	// shares the same (UserID, ProjectID) shape but is a semantically
	// different request the user may legitimately have pending at the same
	// time as a project-role request. This read is the cheap early refusal; the
	// decision that holds under concurrency is the same check inside the write
	// transaction below (#5781). A request whose TTL lapsed does not block, read
	// here or there (#5969).
	now := c.now().UTC()
	if _, err := refuseIfProjectAccessPending(ctx, c.storage, projectID, userID, now); err != nil {
		return nil, err
	}
	expires := now.Add(accessRequestTTL)
	req := &models.AccessRequest{
		ProjectID:     projectID,
		UserID:        userID,
		SuggestedRole: suggestedRole,
		State:         AccessRequestPending,
		Reason:        reason,
		ExpiresAt:     &expires,
		CreatedAt:     now,
	}
	// AUDIT-TX-3: the request and its access_request.created row commit together.
	var created *models.AccessRequest
	if err := c.withAuditedMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
		// Decided again on the requester's row lock (#5781): a request for the same
		// (user, project) that committed after the read above makes this one fail, so
		// at most one is pending per pair and only one notification goes out. No
		// unique index backs this: a database that already holds duplicate pending
		// rows (the race this closes) could not take one without deleting or
		// re-stating a request, or failing the server start on it. On SQLite the
		// write transaction (BEGIN IMMEDIATE) is already serialized, so the lock is a
		// plain read there.
		if _, lerr := tx.LockUserForUpdate(ctx, userID); lerr != nil {
			return lerr
		}
		overdue, perr := refuseIfProjectAccessPending(ctx, tx, projectID, userID, now)
		if perr != nil {
			return perr
		}
		if eerr := expireOverdueAccessRequests(ctx, tx, overdue); eerr != nil {
			return eerr
		}
		var cerr error
		if created, cerr = tx.CreateAccessRequest(ctx, req); cerr != nil {
			return cerr
		}
		c.auditProjectScopedOn(ctx, tgt, "access_request.created", userID, projectID,
			fmt.Sprintf("user %d requested %s access to project %d", userID, suggestedRole, projectID))
		return nil
	}); err != nil {
		if errors.Is(err, ErrProjectAccessRequestPending) {
			return nil, err // the same answer as the early refusal, not a create failure
		}
		return nil, fmt.Errorf("failed to create access request: %w", err)
	}
	c.runPostCommitNotification(ctx, "access_request.created", userID, created, func() error {
		return c.notifyAccessRequested(ctx, created)
	})
	return created, nil
}

// ErrProjectAccessRequestPending is RequestProjectAccess's refusal of a second
// pending project-role request for one (user, project) pair (#G82).
var ErrProjectAccessRequestPending = errors.New("you already have a pending access request for this project")

// refuseIfProjectAccessPending returns ErrProjectAccessRequestPending when userID
// already has a pending project-role (SecretID == nil) request on projectID, and
// otherwise that shape's rows still marked pending whose TTL lapsed by now. st is
// c.storage for the early read and the transaction's handle for the decision.
func refuseIfProjectAccessPending(ctx context.Context, st storage.Storage, projectID, userID uint, now time.Time) ([]*models.AccessRequest, error) {
	return refusePendingAccessRequest(ctx, st, projectID, now, ErrProjectAccessRequestPending, func(e *models.AccessRequest) bool {
		return e.UserID == userID && e.SecretID == nil
	})
}

// refusePendingAccessRequest is the #G82 duplicate check shared by
// RequestProjectAccess and RequestSecretAccess: refusal when one of projectID's
// requests that match is pending and still within its TTL at now. A row still
// marked pending whose ExpiresAt has passed does not block (#5969): the storage
// read returns rows as stored, and only the core ListAccessRequests used to flip
// such a row to expired, so a lapsed request refused every new one until somebody
// listed the project. Those rows are returned for expireOverdueAccessRequests. The
// expiry test is the core ListAccessRequests' own (now after ExpiresAt).
func refusePendingAccessRequest(ctx context.Context, st storage.Storage, projectID uint, now time.Time, refusal error, match func(*models.AccessRequest) bool) ([]*models.AccessRequest, error) {
	existing, err := st.ListAccessRequests(ctx, projectID)
	if err != nil {
		return nil, fmt.Errorf("failed to check existing access requests: %w", err)
	}
	var overdue []*models.AccessRequest
	for _, e := range existing {
		if e.State != AccessRequestPending || !match(e) {
			continue
		}
		if e.ExpiresAt != nil && now.After(*e.ExpiresAt) {
			overdue = append(overdue, e)
			continue
		}
		return nil, refusal
	}
	return overdue, nil
}

// expireOverdueAccessRequests records, in the transaction that creates their
// successor, the expiry of rows refusePendingAccessRequest found lapsed, so the
// old request reads expired rather than pending beside the new one. It is the
// transition every other expiry site writes (the core ListAccessRequests, the
// approve paths): the state only, no audit row of its own; the old request keeps
// its creation row and the new one gets its own. The write is conditional on the
// row still being pending, so an approve, reject or withdraw that committed first
// wins and this is a no-op.
func expireOverdueAccessRequests(ctx context.Context, tx storage.Storage, overdue []*models.AccessRequest) error {
	for _, e := range overdue {
		e.State = AccessRequestExpired
		if _, err := tx.UpdateAccessRequest(ctx, e); err != nil {
			return fmt.Errorf("failed to expire lapsed access request %d: %w", e.ID, err)
		}
	}
	return nil
}

// ListAccessRequests returns a project's access requests, expiring stale pending
// ones lazily on read.
func (c *KeyorixCore) ListAccessRequests(ctx context.Context, projectID uint) ([]*models.AccessRequest, error) {
	rows, err := c.storage.ListAccessRequests(ctx, projectID)
	if err != nil {
		return nil, err
	}
	now := c.now()
	required := c.requiredApprovals()
	for _, req := range rows {
		if req.State == AccessRequestPending && req.ExpiresAt != nil && now.After(*req.ExpiresAt) {
			req.State = AccessRequestExpired
			// Best-effort lazy expiry: a concurrent approve/reject/withdraw that
			// already resolved this request wins and the conditional write no-ops.
			_, _ = c.storage.UpdateAccessRequest(ctx, req)
		}
		// Annotate the dual-control progress for a pending request.
		if req.State == AccessRequestPending {
			req.RequiredApprovals = required
			if approvals, err := c.storage.ListAccessRequestApprovals(ctx, req.ID); err == nil {
				req.ApprovalsReceived = len(approvals)
			}
		}
	}
	return rows, nil
}

// ApproveAccessRequest, a 4-argument convenience wrapper that hardcoded
// approverMachineID=0, was DELETED in #2495. It is deliberately not replaced.
//
// Hardcoding 0 means "there is no acting machine identity", and that is not a
// safe default on this path: a machine caller's approverID is also 0 (ADR-030 —
// a machine identity has no UserID), so the pair (approverID=0,
// approverMachineID=0) is exactly the unauthenticated/system pseudo-actor that
// requireGranterHoldsRolePermissions exempts from the escalation-by-proxy
// ceiling. A machine approver routed through that wrapper was therefore reported
// to the ceiling as trusted-system and skipped it entirely. The bulk
// approve/reject path (bulk_access_requests.go) did exactly that, which is the
// defect #2495 closes.
//
// Call ApproveAccessRequestWithExpiry directly and state the machine identity
// (0 for a genuine human approver) at the call site, so the claim is visible
// where it is made rather than buried in a wrapper.

// SetDualControlPolicy sets the N-of-M approval threshold for access requests
// (A.5.3). <=1 = single approval (the default).
func (c *KeyorixCore) SetDualControlPolicy(requiredApprovals int) {
	c.dualControlRequiredApprovals = requiredApprovals
}

// requiredApprovals returns the dual-control threshold (minimum 1).
func (c *KeyorixCore) requiredApprovals() int {
	if c.dualControlRequiredApprovals > 1 {
		return c.dualControlRequiredApprovals
	}
	return 1
}

// ApproveAccessRequestWithExpiry records an approver's sign-off on a pending request
// and, once the dual-control threshold of K distinct approvers (none the requester)
// is reached, grants the role — TIME-BOUND when grantTTL > 0 (JIT). Below the
// threshold the request stays pending and the returned request carries the M-of-K
// progress. When K is 1 (the default) the first approval grants immediately.
func (c *KeyorixCore) ApproveAccessRequestWithExpiry(ctx context.Context, projectID, requestID, approverID, approverMachineID uint, grantedRole string, grantTTL time.Duration) (*models.AccessRequest, error) {
	if err := c.requireActorActive(ctx, approverID); err != nil { // #4159
		return nil, err
	}

	// #G04-HA: the read-approvals-decide-record sequence must be serialized per
	// REQUEST across every replica, not merely within this process. What #1646
	// established still holds and is not re-litigated here: two racing
	// THRESHOLD-CROSSING approvals cannot double-grant (UserRole's composite
	// primary key makes the loser's AssignUserRole INSERT fail outright, and the
	// grant deliberately precedes CreateAccessRequestApproval), and one approver
	// cannot inflate the count by racing themselves (models.AccessRequestApproval's
	// ux_access_request_approver unique index). Neither constraint covers a pair of
	// DISTINCT approvers that straddles the K-th approval: both read the same
	// below-threshold count, both take recordPartialApproval, and — being distinct
	// approvers granting no role — collide with neither constraint. The request is
	// then left pending holding K valid approvals, needing a (K+1)-th approver that
	// policy never asked for, and nothing ever reconciles it: the only sweep over
	// pending requests expires them at their TTL. A 2-of-N request approved by
	// exactly two people at the same instant lapses instead of granting.
	//
	// It fails CLOSED, never open — approval rows are unique per approver and the
	// finalizing caller is by construction not already among them, so the distinct
	// approver count at finalize is always len(approvals)+1 >= K. The cost is
	// availability (a legitimately-approved break-glass grant that never lands) and
	// audit fidelity (both racers emit the same "approval M of K" ordinal, and the
	// K-th is never recorded) — the latter directly undercutting the ISO 27001
	// A.5.3 / SOX evidence this threshold exists to produce.
	//
	// WithNamedLock is #1646's own general-purpose primitive rather than a bespoke
	// one: a Postgres advisory lock keyed per request, and a process mutex on
	// SQLite where there is no cross-replica concern. Keying on the request (not a
	// single global mutex, as dualControlApprovalMu was) also lets approvals of
	// DIFFERENT requests proceed concurrently, which the mutex it replaces did not.
	var approved *models.AccessRequest
	if err := c.storage.WithNamedLock(ctx, dualControlLockKey(requestID), func(ctx context.Context) error {
		// fn receives the lock-marked ctx and MUST thread it onward: the grant path
		// below reaches AssignUserRole, which takes its own WithNamedLock on
		// sodGrantLockKey. Passing a closed-over ctx instead would drop the
		// reentrancy marker (see store.namedLockHeldCtxKey).
		res, err := c.approveAccessRequestWithExpiryLocked(ctx, projectID, requestID, approverID, approverMachineID, grantedRole, grantTTL)
		if err != nil {
			return err
		}
		approved = res
		return nil
	}); err != nil {
		return nil, err
	}
	return approved, nil
}

// dualControlLockKey names the per-request lock serializing an access request's
// M-of-K approval sequence across replicas. Mirrors sodGrantLockKey's convention
// (rbac_management.go): a stable, collision-free string per protected subject.
func dualControlLockKey(requestID uint) string {
	return fmt.Sprintf("dual-control-approval:request:%d", requestID)
}

// approveAccessRequestWithExpiryLocked is ApproveAccessRequestWithExpiry's body,
// running under the per-request named lock its caller holds. ctx is the
// lock-marked context and must be used for every downstream call.
func (c *KeyorixCore) approveAccessRequestWithExpiryLocked(ctx context.Context, projectID, requestID, approverID, approverMachineID uint, grantedRole string, grantTTL time.Duration) (*models.AccessRequest, error) {
	req, err := c.storage.GetAccessRequest(ctx, requestID)
	if err != nil {
		return nil, classifyReadError(err, "access request not found")
	}
	// The approver is authorized within projectID; a request belonging to another
	// project must not be approvable through it, or the role grant would land in a
	// project the caller has no rights over (cross-project privilege escalation).
	if req.ProjectID != projectID {
		return nil, fmt.Errorf("access request not found")
	}
	if err := refuseSecretScopedOnRolePath(req); err != nil {
		return nil, err
	}
	if req.State != AccessRequestPending {
		return nil, fmt.Errorf("only a pending request can be approved (state is %s)", req.State)
	}
	// The target project must still be live at approval time (#371) — DeleteProject never
	// touches access_requests, so a request can otherwise sit pending across a project
	// soft-delete and be approved afterward, producing a role grant scoped to a
	// nonexistent project that goes live again — against potentially-stale intent — the
	// moment the project is later restored, with no re-review of whether the original
	// approval still makes sense. GetProject's default soft-delete scope makes this check
	// double as the soft-delete check. A delete that commits after this read is caught by
	// the grant itself: assignUserRole re-checks the project with lockLiveParent in its
	// transaction and the refusal rolls the approval back (INFOSEC-LIVENESS-RECHECK-1, C13).
	if _, err := c.storage.GetProject(ctx, req.ProjectID); err != nil {
		// A read FAULT is a retry answer, not "the project is gone".
		return nil, classifyReadError(err, fmt.Sprintf("cannot approve: project %d no longer exists", req.ProjectID))
	}
	// Enforce the request's own TTL here, not only on the list path. GetAccessRequest
	// returns the stored record verbatim, so a request whose expiry has passed is still
	// State==pending until something reconciles it — approving it would grant access on a
	// stale request that should have lapsed. Expire it lazily and refuse.
	if req.ExpiresAt != nil {
		// #1653: refuse a now that looks earlier than one this process has
		// already legitimately observed for an access-request approval --
		// shared with ApproveSecretAccessRequest's identical check
		// (classification_gate.go); see
		// checkAccessRequestApprovalClockNotRegressed's doc comment there.
		if err := c.checkAccessRequestApprovalClockNotRegressed(c.now()); err != nil {
			return nil, err
		}
		if c.now().After(*req.ExpiresAt) {
			req.State = AccessRequestExpired
			// Best-effort: if a concurrent approve/reject/withdraw already resolved this
			// request, the "has expired" refusal below still stands — no role was
			// granted on this path, so there's nothing to unwind either way.
			_, _ = c.storage.UpdateAccessRequest(ctx, req)
			return nil, fmt.Errorf("access request has expired")
		}
	}
	if grantTTL < 0 {
		return nil, fmt.Errorf("grant TTL must not be negative")
	}
	// Maker ≠ checker: a requester cannot approve their own request.
	if approverID == req.UserID {
		return nil, fmt.Errorf("a requester cannot approve their own access request")
	}
	// Determine the role to grant. Under multi-party control (K>1) the role is LOCKED to
	// the request's suggested_role — the value every approver reviews. A per-approver
	// override would let the threshold-crossing approver substitute a higher role than
	// the other K-1 approvers consented to (a dual-control escalation). Single-control
	// (K=1) keeps the approve-with-a-different-role override, where one approver is the
	// whole decision anyway.
	required := c.requiredApprovals()
	role, err := resolveApprovalRole(req, grantedRole, required)
	if err != nil {
		return nil, err
	}
	roleModel, err := c.storage.GetRoleByName(ctx, role)
	if err != nil {
		if !isPositiveNotFound(err) {
			return nil, classifyReadError(err, "") // a read FAULT is a retry answer, not "unknown role"
		}
		return nil, fmt.Errorf("unknown role %q: %w", role, err)
	}
	// Privilege ceiling: an approver may not grant a role unless they themselves
	// hold every permission it bundles (escalation-by-proxy guard), not merely an
	// admin-tier role name.
	if approverMachineID != 0 {
		ctx = WithSelfMachineGranter(ctx, approverMachineID)
	}
	if err := c.requireGranterHoldsRolePermissions(ctx, approverID, roleModel.ID, Scope{ProjectID: req.ProjectID}, approverMachineID != 0); err != nil {
		return nil, err
	}
	// One sign-off per distinct approver.
	approvals, err := c.storage.ListAccessRequestApprovals(ctx, requestID)
	if err != nil {
		return nil, fmt.Errorf("failed to read approvals: %w", err)
	}
	if hasAlreadyApproved(approvals, approverID, approverMachineID) {
		return nil, fmt.Errorf("you have already approved this request")
	}
	// Only approvers who may still approve count (RACE-DUALCONTROL-1,
	// countEligibleApprovalsOn below): a revoked, suspended or deleted
	// approver's row stays, but no longer moves the request toward its grant.
	eligible, err := countEligibleApprovalsOn(ctx, c.storage, approvals, roleModel.ID, Scope{ProjectID: req.ProjectID})
	if err != nil {
		return nil, err
	}
	received := eligible + 1
	// Below the threshold: record the approval, stay pending, notify, return progress.
	if received < required {
		return c.recordPartialApproval(ctx, req, requestID, approverID, approverMachineID, received, required)
	}
	// Threshold reached — grant the role and finalize.
	return c.finalizeAccessRequestApproval(ctx, req, approverID, approverMachineID, roleModel, grantTTL, received, required)
}

// resolveApprovalRole determines the role string to grant for an approval, enforcing
// the dual-control lock when required > 1.
func resolveApprovalRole(req *models.AccessRequest, grantedRole string, required int) (string, error) {
	role := grantedRole
	if role == "" {
		role = req.SuggestedRole
	}
	if required > 1 {
		if req.SuggestedRole == "" {
			return "", fmt.Errorf("a %d-of-N access request must specify the role at request time", required)
		}
		if grantedRole != "" && grantedRole != req.SuggestedRole {
			return "", fmt.Errorf("under %d-of-N approval the granted role is fixed to the requested role %q and cannot be changed by an approver", required, req.SuggestedRole)
		}
		role = req.SuggestedRole
	}
	if role == "" {
		return "", fmt.Errorf("a role to grant is required")
	}
	return role, nil
}

// hasAlreadyApproved reports whether the (approverID, approverMachineID) principal
// already appears in the existing approvals. #1573: approverID alone is 0 for
// EVERY machine caller (ADR-030, no UserID), so comparing only ApproverID would
// treat any two distinct machine approvers as the same approver — the second,
// genuinely different machine's legitimate sign-off would be rejected as a
// duplicate, making a K>=2 threshold unreachable via machine approvers.
// approverMachineID is 0 for a human approver, so the tuple comparison reduces
// to the original ApproverID-only check for the human case unchanged.
func hasAlreadyApproved(approvals []*models.AccessRequestApproval, approverID, approverMachineID uint) bool {
	for _, a := range approvals {
		if a.ApproverID == approverID && a.ApproverMachineIdentityID == approverMachineID {
			return true
		}
	}
	return false
}

// recordPartialApproval handles the below-threshold path: records the approval, stays
// pending, notifies, and returns progress annotations on the request.
func (c *KeyorixCore) recordPartialApproval(ctx context.Context, req *models.AccessRequest, requestID, approverID, approverMachineID uint, received, required int) (*models.AccessRequest, error) {
	// AUDIT-TX-3: the sign-off counts toward a grant, so its row commits with it.
	if err := c.withAuditedMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
		if err := tx.CreateAccessRequestApproval(ctx, &models.AccessRequestApproval{
			RequestID: requestID, ApproverID: approverID, ApproverMachineIdentityID: approverMachineID, CreatedAt: c.now(),
		}); err != nil {
			return err
		}
		c.auditProjectScopedOn(ctx, tgt, "access_request.approval_recorded", approverID, req.ProjectID,
			fmt.Sprintf("approval %d of %d recorded for access request %d", received, required, req.ID))
		return nil
	}); err != nil {
		return nil, fmt.Errorf("failed to record approval: %w", err)
	}
	c.runPostCommitNotification(ctx, "access_request.approval_recorded", approverID, req, func() error {
		return c.notifyApprovalProgress(ctx, req, received, required)
	})
	req.ApprovalsReceived = received
	req.RequiredApprovals = required
	return req, nil
}

// finalizeAccessRequestApproval handles the threshold-reached path: grants the role,
// records the approval, and updates the request state atomically. On a concurrent
// write race (!ok) nothing is granted at all — the whole sequence rolls back.
//
// The grant, the approval record, and the request-state update all run inside ONE
// storage.WithTransaction, instead of granting first and compensating with a
// separate RemoveUserRole call if a later step fails (the pre-fix shape, PR #2306).
// Compensating-after-the-fact had two real costs this closes: (1) a window existed,
// between the grant's own commit and the compensating revert's commit, where the
// role was genuinely, visibly granted — anything reading UserRole state in that
// window (an auth check, a token mint) saw an over-grant that was about to be
// un-done; true atomicity removes that window entirely, not just shortens it. (2) a
// CreateAccessRequestApproval storage error reverted correctly but still left a new
// "approval_race_reverted" AuditEvent behind — the operation's only observable
// effect for a reported failure — which FuzzStorageFaultOperations' oracle (a)
// flags as "reported an ERROR but logical state changed anyway" (found via
// REST PUT /api/v1/projects/{id}/access-requests/{requestId}, fault
// CreateAccessRequestApproval#1/error, GH #2407). A clean rollback has no such
// side effect: a reported failure now means PRECISELY "nothing happened," matching
// every other mutating call's own error contract.
//
// Mirrors the SoD-grant locking AssignUserRole/AssignUserRoleWithExpiry use
// (#1646, sodGrantLockKey): the lock must still span the SoD check and the write
// so a concurrent grant cannot slip in between them, but the write itself needs to
// also cover CreateAccessRequestApproval/UpdateAccessRequest atomically — grant
// ceiling + SoD check stay as plain reads immediately before the lock/transaction
// (same timing the two functions above already use), the lock is taken once, and
// the transaction opens INSIDE it (pg_advisory_lock is session-scoped, independent
// of transaction boundaries, so nesting a transaction inside an already-held
// named lock is the same safe shape WithNamedLock's own call sites already rely
// on elsewhere).
func (c *KeyorixCore) finalizeAccessRequestApproval(ctx context.Context, req *models.AccessRequest, approverID, approverMachineID uint, roleModel *models.Role, grantTTL time.Duration, received, required int) (*models.AccessRequest, error) {
	now := c.now()
	scope := storage.Scope{ProjectID: req.ProjectID}
	grantDesc := roleModel.Name
	var expiresAt time.Time
	if grantTTL > 0 {
		expiresAt = now.Add(grantTTL)
		grantDesc = fmt.Sprintf("%s until %s (TTL %s)", roleModel.Name, expiresAt.UTC().Format(time.RFC3339), grantTTL)
	}
	// Same gates AssignUserRole(WithExpiry) apply, run once here up front: the
	// role-scope check (#3546), the escalation-by-proxy grant ceiling
	// (#93/#107/#141) and (inside the lock below) the #419 separation-of-duties
	// preventive check.
	if err := c.requireScopeValidForRoleModel(ctx, roleModel, scope); err != nil {
		return nil, fmt.Errorf("failed to grant role: %w", err)
	}
	if err := c.requireGranterHoldsRolePermissions(ctx, approverID, roleModel.ID, scope, approverMachineID != 0); err != nil {
		return nil, fmt.Errorf("failed to grant role: %w", err)
	}

	raceLost := false
	err := c.storage.WithNamedLock(ctx, sodGrantLockKey("user", req.UserID), func(ctx context.Context) error {
		if err := c.requireNoSoDViolation(ctx, req.UserID, roleModel.ID); err != nil {
			return err
		}
		// AUDIT-TX-2: the grant's role.assigned row and the access_request.approved
		// row are the last statements of the same transaction.
		return txConflictFault(c.withAuditedMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
			if err := sodUserGrantFence(req.UserID, []uint{roleModel.ID}, Scope{})(ctx, tx); err != nil {
				return err
			}
			// ADR-139: the finalizing approver's liveness again, on its locked row
			// (actorActiveFence); the other approvers are re-checked below.
			if err := requireActorActiveInTx(ctx, tx, humanActorID(approverID, approverMachineID != 0)); err != nil {
				return err
			}
			if grantTTL > 0 {
				if err := tx.AssignRoleWithExpiry(ctx, req.UserID, roleModel.ID, scope, expiresAt); err != nil {
					return fmt.Errorf("failed to grant role: %w", err)
				}
			} else if err := tx.AssignRole(ctx, req.UserID, roleModel.ID, scope); err != nil {
				return fmt.Errorf("failed to grant role: %w", err)
			}
			if err := tx.CreateAccessRequestApproval(ctx, &models.AccessRequestApproval{
				RequestID: req.ID, ApproverID: approverID, ApproverMachineIdentityID: approverMachineID, CreatedAt: now,
			}); err != nil {
				return fmt.Errorf("failed to record approval: %w", err)
			}
			// The last read before the request is marked approved: an approver
			// revoked after the count above is seen here and the grant rolls
			// back (RACE-DUALCONTROL-1).
			if err := requireApprovalThresholdStillMetOn(ctx, tx, req.ID, roleModel.ID, scope, required, approverID, approverMachineID); err != nil {
				return err
			}
			req.State = AccessRequestApproved
			req.GrantedRole = roleModel.Name
			req.ResolvedBy = approverID
			req.ResolvedByMachineIdentityID = approverMachineID
			req.ResolvedAt = &now
			ok, err := tx.UpdateAccessRequest(ctx, req)
			if err != nil {
				return fmt.Errorf("failed to update access request: %w", err)
			}
			if !ok {
				// The request stopped being pending between the read in
				// approveAccessRequestWithExpiryLocked and this write — most likely a
				// concurrent WithdrawAccessRequest/RejectAccessRequest (neither takes
				// this request's dualControlLockKey lock) won the race. Returning an
				// error here rolls back the grant and the approval record together —
				// nothing to revert afterward, since nothing committed.
				raceLost = true
				return fmt.Errorf("access request was concurrently withdrawn or resolved")
			}
			c.LogRoleAssignedOn(ctx, tgt, approverID, req.UserID, roleModel.ID, scope)
			c.auditProjectScopedOn(ctx, tgt, "access_request.approved", approverID, req.ProjectID,
				fmt.Sprintf("approved access request %d for user %d as %s (%d approval(s))", req.ID, req.UserID, grantDesc, received))
			return nil
		}))
	})
	if err != nil {
		if raceLost {
			return nil, fmt.Errorf("access request was concurrently withdrawn or resolved; no role was granted")
		}
		return nil, err
	}

	// Notify only once the transaction (grant + audit rows) has committed.
	c.runPostCommitNotification(ctx, "access_request.approved", approverID, req, func() error {
		return c.notifyAccessResolved(ctx, req, true)
	})
	req.ApprovalsReceived = received
	req.RequiredApprovals = required
	return req, nil
}

// notifyApprovalProgress alerts the project's approvers that a request needs more
// sign-offs (best-effort). It returns every failure for runPostCommitNotification
// to record; whoever WAS resolved is still notified.
func (c *KeyorixCore) notifyApprovalProgress(ctx context.Context, req *models.AccessRequest, received, required int) error {
	var errs []error
	recipients, rerr := c.projectAdminRecipients(ctx, req.ProjectID) // partial result still notified (best-effort)
	if rerr != nil {
		errs = append(errs, fmt.Errorf("resolve project %d admins (%d resolved), some admins may not be notified: %w", req.ProjectID, len(recipients), rerr))
	}
	pid := req.ProjectID
	label := c.projectLabel(ctx, req.ProjectID)
	link := fmt.Sprintf("/projects/%d", req.ProjectID)
	msg := fmt.Sprintf("Access request %d for %s has %d of %d approvals — another approver is needed.", req.ID, label, received, required)
	for _, uid := range recipients {
		if uid == req.UserID {
			continue
		}
		errs = append(errs, c.notifyChecked(ctx, uid, NotificationAccessRequested, "Access request needs another approval", msg, &pid, link, models.NotificationSeverityNone))
	}
	return errors.Join(errs...)
}

// refuseSecretScopedOnRolePath refuses a secret-scoped request (SecretID set) on
// the project/role decision path (#5307). That path is gated by roles.assign; a
// secret-scoped request is decided only by ApproveSecretAccessRequest /
// RejectSecretAccessRequest, which require admin authority at the request's
// project (the restricted-secret ceiling). Deciding it here would skip that bar.
func refuseSecretScopedOnRolePath(req *models.AccessRequest) error {
	if req.SecretID == nil {
		return nil
	}
	return permissionDeniedf("access request %d is secret-scoped: decide it through the secret access-request path", req.ID)
}

// RejectAccessRequest rejects a pending project/role request with a reason. A
// secret-scoped request is refused (#5307): RejectSecretAccessRequest decides it.
func (c *KeyorixCore) RejectAccessRequest(ctx context.Context, projectID, requestID, approverID, approverMachineID uint, reason string) (*models.AccessRequest, error) {
	if err := c.requireActorActive(ctx, approverID); err != nil { // #4159, as ApproveAccessRequestWithExpiry
		return nil, err
	}
	return c.rejectAccessRequest(ctx, projectID, requestID, approverID, approverMachineID, reason, false)
}

// rejectAccessRequest is RejectAccessRequest's state transition, audit and
// notification. secretPath is true only for RejectSecretAccessRequest, which has
// already cleared the secret path's admin-authority ceiling.
func (c *KeyorixCore) rejectAccessRequest(ctx context.Context, projectID, requestID, approverID, approverMachineID uint, reason string, secretPath bool) (*models.AccessRequest, error) {
	req, err := c.storage.GetAccessRequest(ctx, requestID)
	if err != nil {
		return nil, classifyReadError(err, "access request not found")
	}
	if req.ProjectID != projectID {
		return nil, fmt.Errorf("access request not found")
	}
	if !secretPath {
		if err := refuseSecretScopedOnRolePath(req); err != nil {
			return nil, err
		}
	}
	if req.State != AccessRequestPending {
		return nil, fmt.Errorf("only a pending request can be rejected (state is %s)", req.State)
	}
	now := c.now()
	req.State = AccessRequestRejected
	req.Reason = reason
	req.ResolvedBy = approverID
	req.ResolvedByMachineIdentityID = approverMachineID
	req.ResolvedAt = &now
	// AUDIT-TX-3: rejecting grants nothing (the pending ask ends without a role), so it
	// is a narrowing decision and, like WithdrawAccessRequest, never blocked by the audit
	// log: its access_request.rejected row is owed from this transaction (Andrei
	// 2026-10-20, ask 3482-reject-access-request-direction: a narrowing decision is
	// never blocked).
	if err := c.withOwedAuditMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
		ok, uerr := tx.UpdateAccessRequest(ctx, req)
		if uerr != nil {
			return fmt.Errorf("failed to update access request: %w", uerr)
		}
		if !ok {
			// The request stopped being pending between the read above and this write —
			// e.g. a concurrent approval already granted the role and moved it to
			// approved. Refuse rather than silently reporting a rejection that never
			// took effect (#277's TOCTOU pattern, applied here too).
			return fmt.Errorf("access request is no longer pending (it was concurrently approved or resolved)")
		}
		c.auditProjectScopedOn(ctx, tgt, "access_request.rejected", approverID, req.ProjectID,
			fmt.Sprintf("rejected access request %d for user %d", req.ID, req.UserID))
		return nil
	}); err != nil {
		return nil, err
	}
	c.runPostCommitNotification(ctx, "access_request.rejected", approverID, req, func() error {
		return c.notifyAccessResolved(ctx, req, false)
	})
	return req, nil
}

// WithdrawAccessRequest lets the requester cancel their own pending request.
// #G14: a nonexistent requestID and one that exists but belongs to another
// user both yield the SAME "access request not found" error — a distinct "not
// your access request" message would let a caller enumerate which request IDs
// exist (and are owned by someone else) purely from the response shape.
func (c *KeyorixCore) WithdrawAccessRequest(ctx context.Context, requestID, userID uint) error {
	notFound := fmt.Errorf("access request not found")
	req, err := c.storage.GetAccessRequest(ctx, requestID)
	if err != nil {
		return classifyReadError(err, notFound.Error())
	}
	if req.UserID != userID {
		return notFound
	}
	if req.State != AccessRequestPending {
		return fmt.Errorf("only a pending request can be withdrawn (state is %s)", req.State)
	}
	now := c.now()
	req.State = AccessRequestWithdrawn
	req.ResolvedAt = &now
	// AUDIT-TX-3: withdrawing is the requester narrowing their own pending ask, so it
	// is never blocked by the audit log: its row is owed from this transaction.
	return c.withOwedAuditMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
		ok, uerr := tx.UpdateAccessRequest(ctx, req)
		if uerr != nil {
			return fmt.Errorf("failed to update access request: %w", uerr)
		}
		if !ok {
			// The request stopped being pending between the read above and this write —
			// e.g. a concurrent approval already granted the role and moved it to
			// approved. Refuse rather than silently reporting a withdrawal that never
			// took effect while a role grant is live behind it (#277).
			return fmt.Errorf("access request is no longer pending (it was concurrently approved or resolved)")
		}
		c.auditProjectScopedOn(ctx, tgt, "access_request.withdrawn", userID, req.ProjectID,
			fmt.Sprintf("withdrew access request %d", req.ID))
		return nil
	})
}

// auditProjectScoped writes a project-scoped audit event with an actor.
func (c *KeyorixCore) auditProjectScoped(ctx context.Context, eventType string, actorID, projectID uint, description string) {
	c.auditProjectScopedOn(ctx, c.auditNow(), eventType, actorID, projectID, description)
}

// auditProjectScopedOn is auditProjectScoped against an explicit audit target.
func (c *KeyorixCore) auditProjectScopedOn(ctx context.Context, tgt auditTarget, eventType string, actorID, projectID uint, description string) {
	aid, pid := actorID, projectID
	c.writeAuditEventFullOn(ctx, tgt, eventType, &aid, nil, &pid, "", description)
}

// auditProjectScopedFailed is auditProjectScoped for an event that records a
// failure: stored with Success=false (#3363).
func (c *KeyorixCore) auditProjectScopedFailed(ctx context.Context, eventType string, actorID, projectID uint, description string) {
	aid, pid := actorID, projectID
	c.writeAuditEventFailedFull(ctx, eventType, &aid, nil, &pid, "", description)
}

// RACE-DUALCONTROL-1: an M-of-K approval counts approvers who STILL may approve.
//
// An approval row records that its approver had the authority to approve when
// they signed off. Nothing removes the row when that authority goes away: a
// role removal, a suspension or a deletion leaves it in place. Counting rows
// alone therefore let a request reach its threshold on the sign-off of someone
// who could no longer approve it — revoke one of two approvers of a 3-of-N
// request, and a single further approval granted the role. The threshold is a
// statement about the people who agree NOW, so each counted approver is judged
// again, from fresh rows, by the same tests an approval itself must pass:
//
//   - the account is active and not login-blocked (requireActorActive), or for
//     a machine approver its identity is active;
//   - it holds roles.assign at the request's scope, and every permission of
//     the role being granted (requireGranterHoldsRolePermissions).
//
// countEligibleApprovalsOn runs before the threshold decision (the count), and
// again inside the grant's transaction as its last read before the request is
// marked approved (requireApprovalThresholdStillMetOn), so a revocation that
// commits while the approval is between its count and its grant is seen and
// the grant rolls back. A revocation that commits after that read serializes
// after the grant: the approvers were all eligible when it was decided.

// approverStillEligibleOn reports whether approval's approver may still count
// toward a request for a role bundling perms at scope, reading through st.
// A positive not-found (the approver was deleted) is "not eligible"; a read
// fault is returned so the caller fails closed with a retry answer.
func approverStillEligibleOn(ctx context.Context, st storage.Storage, approval *models.AccessRequestApproval, perms []*models.Permission, scope Scope) (bool, error) {
	machineID := approval.ApproverMachineIdentityID
	if machineID != 0 {
		m, err := st.GetMachineIdentity(ctx, machineID)
		if err != nil {
			if isPositiveNotFound(err) {
				return false, nil
			}
			return false, err
		}
		if m == nil || m.State != MachineActive {
			return false, nil
		}
	} else {
		u, err := st.GetUser(ctx, approval.ApproverID)
		if err != nil {
			if isPositiveNotFound(err) {
				return false, nil
			}
			return false, err
		}
		if u == nil || !u.IsActive || AccountLoginBlocked(u.ID, u.AccountState) {
			return false, nil
		}
	}
	names := make([]string, 0, len(perms)+1)
	names = append(names, "roles.assign")
	for _, p := range perms {
		names = append(names, p.Name)
	}
	for _, name := range names {
		var r *storage.PrincipalPermission
		var err error
		if machineID != 0 {
			r, err = st.ResolveMachinePermissionAt(ctx, machineID, scope, name)
		} else {
			r, err = st.ResolveUserPermissionAt(ctx, approval.ApproverID, scope, name)
		}
		if err != nil {
			return false, err
		}
		// Same reading as userHasScopedPermission: no role at scope is a no; a
		// bypass role is a yes for every permission.
		if r == nil || len(r.RoleIDs) == 0 {
			return false, nil
		}
		if !r.BypassesPermissionChecks && !r.HasPermission {
			return false, nil
		}
	}
	return true, nil
}

// countEligibleApprovalsOn returns how many of approvals still count toward a
// request for roleID at scope (approverStillEligibleOn), reading through st.
func countEligibleApprovalsOn(ctx context.Context, st storage.Storage, approvals []*models.AccessRequestApproval, roleID uint, scope Scope) (int, error) {
	if len(approvals) == 0 {
		return 0, nil
	}
	perms, err := st.GetRolePermissions(ctx, roleID)
	if err != nil {
		return 0, fmt.Errorf("failed to resolve role permissions: %w", &storageReadFault{cause: err})
	}
	n := 0
	for _, a := range approvals {
		ok, err := approverStillEligibleOn(ctx, st, a, perms, scope)
		if err != nil {
			return 0, fmt.Errorf("failed to re-check approver authority: %w", &storageReadFault{cause: err})
		}
		if ok {
			n++
		}
	}
	return n, nil
}

// requireApprovalThresholdStillMetOn is the grant transaction's re-check: it
// re-lists requestID's approvals through tx and refuses unless the finalizing
// approver plus the OTHER approvers still eligible reach required. The
// finalizing approver is counted as one, the same way the count before the
// grant counts them: this very call just judged them (requireActorActive,
// requireGranterHoldsRolePermissions). The refusal rolls the grant back;
// nothing is granted.
func requireApprovalThresholdStillMetOn(ctx context.Context, tx storage.Storage, requestID, roleID uint, scope Scope, required int, approverID, approverMachineID uint) error {
	approvals, err := tx.ListAccessRequestApprovals(ctx, requestID)
	if err != nil {
		return fmt.Errorf("failed to read approvals: %w", &storageReadFault{cause: err})
	}
	others := make([]*models.AccessRequestApproval, 0, len(approvals))
	for _, a := range approvals {
		if a.ApproverID != approverID || a.ApproverMachineIdentityID != approverMachineID {
			others = append(others, a)
		}
	}
	eligible, err := countEligibleApprovalsOn(ctx, tx, others, roleID, scope)
	if err != nil {
		return err
	}
	eligible++
	if eligible < required {
		return fmt.Errorf("access request has %d of %d approvals from approvers who may still approve it "+
			"(an approver's access was revoked); no role was granted: %w", eligible, required, ErrPermissionDenied)
	}
	return nil
}
