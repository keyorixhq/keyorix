// classification_gate.go — read-time enforcement for the highest data-
// classification tier ("restricted", see classification.go's package doc).
//
// Off by default (config classification.restricted_requires_approval, mirrored
// in-process as KeyorixCore.classificationRestrictedRequiresApproval): with the
// setting off, this file changes nothing — every existing deployment, and every
// pre-existing test, is completely unaffected. See classification.go for why
// this had to stay opt-in rather than becoming an automatic control the moment a
// secret is labelled "restricted".
//
// When the setting is on, a direct read of a "restricted" secret's VALUE (not
// its metadata — GetSecret/ListSecrets never consult this gate, only the
// GetSecretValue*/GetSecretValueByVersion* family does, via
// checkRestrictedSecretReadApproval) requires an approved, secret-scoped access
// request. This reuses the AccessRequest model/table and its whole state
// machine, storage, audit, and notification conventions from invitations.go
// (ADR-024) — the smallest safe extension found: a nullable AccessRequest.
// SecretID narrows a request from "role at a project" to "read this one secret".
//
// It deliberately does NOT reuse ApproveAccessRequestWithExpiry to resolve a
// secret-scoped request: that function's entire body is about granting an RBAC
// role (dual-control math keyed to a role name, the escalation-ceiling check
// scoped to roles, "a role to grant is required" as a hard precondition) and a
// secret-scoped approval grants no role at all — bending it to accept an empty
// role would be forcing a project/role-shaped function into a shape it wasn't
// designed for. RequestSecretAccess/ApproveSecretAccessRequest are new, narrow
// functions built for exactly this; RejectAccessRequest and
// WithdrawAccessRequest, which do nothing role-specific, are reused unchanged —
// they already work for a SecretID-scoped row exactly as they do for a
// project/role one.
package core

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// PermSecretReadRestricted is the permission a user must hold at the secret's
// project scope — in addition to the base "secrets.read" RBAC grant — when
// classification.restricted_requires_permission is enabled. Admin and
// project_admin roles bypass this check via Authorize's admin-role shortcut;
// everyone else needs an explicit grant on their role.
const PermSecretReadRestricted = "secrets.read.restricted"

// defaultMFAStepUpWindow is the fallback step-up window when the config value is 0.
const defaultMFAStepUpWindow = 15 * time.Minute

// SetClassificationRestrictedRequiresApproval mirrors config classification.
// restricted_requires_approval. false (the default, and the zero value) leaves
// "restricted" purely informational — identical to today's behaviour. See
// KeyorixCore.classificationRestrictedRequiresApproval.
func (c *KeyorixCore) SetClassificationRestrictedRequiresApproval(enabled bool) {
	c.classificationRestrictedRequiresApproval = enabled
}

// SetClassificationRestrictedRequiresPermission mirrors config classification.
// restricted_requires_permission. false (the default) leaves the permission gate
// inactive — any user who passes the base secrets.read RBAC check can read a
// "restricted" secret's value. When true, the user must ALSO hold
// PermSecretReadRestricted at the secret's project scope (or be an admin). Can
// be combined with SetClassificationRestrictedRequiresApproval.
func (c *KeyorixCore) SetClassificationRestrictedRequiresPermission(enabled bool) {
	c.classificationRestrictedRequiresPermission = enabled
}

// SetClassificationRestrictedRequiresMFAStepUp mirrors config classification.
// restricted_requires_mfa_stepup and restricted_mfa_stepup_window_minutes.
// When enabled, reading a "restricted" secret requires a recent MFA verification
// (within windowMinutes minutes; 0 = 15 min default). Can be combined with the
// other gate flags.
func (c *KeyorixCore) SetClassificationRestrictedRequiresMFAStepUp(enabled bool, windowMinutes int) {
	c.classificationRestrictedRequiresMFAStepUp = enabled
	if windowMinutes > 0 {
		c.classificationRestrictedMFAStepUpWindow = time.Duration(windowMinutes) * time.Minute
	} else {
		c.classificationRestrictedMFAStepUpWindow = defaultMFAStepUpWindow
	}
}

// mfaStepUpWindow returns the effective step-up window, defaulting when 0.
func (c *KeyorixCore) mfaStepUpWindow() time.Duration {
	if c.classificationRestrictedMFAStepUpWindow > 0 {
		return c.classificationRestrictedMFAStepUpWindow
	}
	return defaultMFAStepUpWindow
}

// checkRestrictedSecretReadApproval is the fail-closed gate every secret VALUE
// read path routes through (see versions.go/secret_render.go). It is a no-op
// unless at least one classification gate setting is active AND the secret's
// classification is exactly ClassificationRestricted — a lower tier is never
// gated regardless of configuration (#128's product decision).
//
// Three independent guards can be active simultaneously; when multiple are on,
// ALL must be satisfied — defense in depth:
//
//  1. restricted_requires_permission: the user must hold PermSecretReadRestricted
//     at the secret's project scope (or be an admin). Checked first — fast RBAC
//     lookup, no per-secret DB query.
//  2. restricted_requires_approval: the user must have an approved, secret-scoped
//     access request. Checked second.
//  3. restricted_requires_mfa_stepup: the user must hold an active
//     MFAStepUpGrant with Purpose == MFAStepUpPurposeRestrictedSecretRead,
//     minted either by an explicit VerifyMFAStepUp call or ambiently by a
//     WebAuthn login (FinishWebAuthnLogin/FinishWebAuthnPasswordlessLogin),
//     within the configured step-up window (default 15 min). This purpose is
//     distinct from MFAStepUpPurposeReauth (requireReauth's account-security-
//     change gate) — the two never satisfy each other.
//
// userID identifies the acting human principal, if any. 0 means the read has no
// identifiable user behind it — a machine/service-account credential, the
// embedded-mode CLI, or any other caller without a user context. Such a read is
// ALWAYS denied when any gate is active: no silent bypass for automation. A
// machine identity that needs a restricted secret goes through the same human
// flow on behalf of a user. Any failure to positively confirm a gate condition —
// including a storage error — denies the read; this never fails open.
//
// A refusal (no user, or a gate condition not met) matches ErrPermissionDenied, so
// a transport answers it 403 by kind. A storage failure while checking a gate
// ("could not verify ...") does not: it still denies, but as a 5xx.
func (c *KeyorixCore) checkRestrictedSecretReadApproval(ctx context.Context, secret *models.SecretNode, userID uint) error {
	if !c.classificationRestrictedRequiresApproval && !c.classificationRestrictedRequiresPermission && !c.classificationRestrictedRequiresMFAStepUp {
		return nil
	}
	if secret == nil || secret.Classification != ClassificationRestricted {
		return nil
	}
	if userID == 0 {
		return classificationGateDeniedf("secret %q is restricted: this read has no identifiable user — automated/machine reads of restricted secrets are always denied when any classification gate is active", secret.Name)
	}

	// Gate 1: narrower RBAC permission (fast path — no per-secret DB query).
	if c.classificationRestrictedRequiresPermission {
		if err := c.checkRestrictedPermissionGate(ctx, secret, userID); err != nil {
			return err
		}
	}
	// Gate 2: approved secret-scoped access request.
	if c.classificationRestrictedRequiresApproval {
		if err := c.checkRestrictedApprovalGate(ctx, secret, userID); err != nil {
			return err
		}
	}
	// Gate 3: recent MFA step-up (completed within the configured window).
	if c.classificationRestrictedRequiresMFAStepUp {
		if err := c.checkRestrictedMFAGate(ctx, secret, userID); err != nil {
			return err
		}
	}

	return nil
}

// ErrClassificationGateDenied is matched (errors.Is) by every refusal of the
// restricted-classification gate (checkRestrictedSecretReadApproval): no
// identifiable user, the restricted-read permission, an approved access request
// or a recent MFA step-up missing. It also matches ErrPermissionDenied, so a
// transport still answers it 403 by kind; a caller that folds ErrPermissionDenied
// into "not found" to hide a secret's existence (CopySecret) checks it first:
// the gate runs only after the caller's ordinary read permission was granted, so
// its reason (e.g. "re-authenticate with your second factor") is the actionable
// answer, not an existence oracle (#3804).
var ErrClassificationGateDenied = errors.New("restricted-classification gate refused the read")

// classificationGateDeniedError renders as its own text and matches
// ErrClassificationGateDenied and ErrPermissionDenied.
type classificationGateDeniedError struct{ msg string }

func (e *classificationGateDeniedError) Error() string { return e.msg }
func (e *classificationGateDeniedError) Is(target error) bool {
	return target == ErrClassificationGateDenied || target == ErrPermissionDenied
}

func classificationGateDeniedf(format string, a ...any) error {
	return &classificationGateDeniedError{msg: fmt.Sprintf(format, a...)}
}

func (c *KeyorixCore) checkRestrictedPermissionGate(ctx context.Context, secret *models.SecretNode, userID uint) error {
	scope := Scope{ProjectID: secret.ProjectID, EnvironmentID: secret.EnvironmentID}
	ok, err := c.Authorize(ctx, userID, PermSecretReadRestricted, scope)
	if err != nil {
		return fmt.Errorf("secret %q is restricted: could not verify the %q permission: %w", secret.Name, PermSecretReadRestricted, err)
	}
	if !ok {
		return classificationGateDeniedf("secret %q is restricted: the %q permission is required at the project scope to read this secret's value", secret.Name, PermSecretReadRestricted)
	}
	return nil
}

func (c *KeyorixCore) checkRestrictedApprovalGate(ctx context.Context, secret *models.SecretNode, userID uint) error {
	ok, err := c.hasApprovedSecretAccessRequest(ctx, secret.ProjectID, secret.ID, userID)
	if err != nil {
		return fmt.Errorf("secret %q is restricted: could not verify an approved access request: %w", secret.Name, err)
	}
	if !ok {
		return classificationGateDeniedf("secret %q is restricted: an approved access request for this specific secret is required before its value can be read", secret.Name)
	}
	return nil
}

func (c *KeyorixCore) checkRestrictedMFAGate(ctx context.Context, secret *models.SecretNode, userID uint) error {
	grant, err := c.storage.GetActiveMFAStepUpGrant(ctx, userID, models.MFAStepUpPurposeRestrictedSecretRead, c.now())
	if err != nil {
		return fmt.Errorf("secret %q is restricted: could not verify MFA step-up: %w", secret.Name, err)
	}
	if grant == nil {
		return classificationGateDeniedf("secret %q is restricted: a recent MFA verification (within %s) is required to read this secret's value — re-authenticate with your second factor", secret.Name, c.mfaStepUpWindow())
	}
	return nil
}

// hasApprovedSecretAccessRequest reports whether userID holds a still-approved
// (not later withdrawn/rejected — those are terminal states a request can't
// leave) secret-scoped AccessRequest for secretID. Approval is permanent once
// granted (no separate re-expiry), the same default as a project/role request
// approved with no grant TTL — mirrored here for consistency rather than
// inventing a second expiry model.
//
// Future: a grant_expires_at nullable field on AccessRequest would allow
// time-bounded approvals (e.g. "approved for 4 hours"). Until then,
// revoke the AccessRequest row directly to end access.
//
// Listing by project and filtering in memory reuses the existing
// ListAccessRequests storage method as-is (no storage interface change): access
// requests per project are not high-cardinality, and this mirrors the same
// list-then-filter pattern ApproveAccessRequestWithExpiry itself uses for
// ListAccessRequestApprovals.
func (c *KeyorixCore) hasApprovedSecretAccessRequest(ctx context.Context, projectID, secretID, userID uint) (bool, error) {
	rows, err := c.storage.ListAccessRequests(ctx, projectID)
	if err != nil {
		return false, err
	}
	for _, req := range rows {
		if req.SecretID != nil && *req.SecretID == secretID && req.UserID == userID && req.State == AccessRequestApproved {
			return true, nil
		}
	}
	return false, nil
}

// ErrSecretAccessRequestPending is RequestSecretAccess's refusal of a second
// pending request for one (user, secret) pair (#G82).
var ErrSecretAccessRequestPending = errors.New("you already have a pending access request for this secret")

// refuseIfSecretAccessPending returns ErrSecretAccessRequestPending when userID
// already has a pending request for secretID (in projectID), and otherwise that
// shape's rows still marked pending whose TTL lapsed by now. st is c.storage for
// the early read and the transaction's handle for the decision.
func refuseIfSecretAccessPending(ctx context.Context, st storage.Storage, projectID, secretID, userID uint, now time.Time) ([]*models.AccessRequest, error) {
	return refusePendingAccessRequest(ctx, st, projectID, now, ErrSecretAccessRequestPending, func(e *models.AccessRequest) bool {
		return e.UserID == userID && e.SecretID != nil && *e.SecretID == secretID
	})
}

// RequestSecretAccess creates a pending, secret-scoped access request: approval
// to read ONE specific secret's value, distinct from RequestProjectAccess's
// broader project/role grant. Reuses the AccessRequest model/table and the
// standard accessRequestTTL (ADR-024); the project is inferred from the secret.
func (c *KeyorixCore) RequestSecretAccess(ctx context.Context, secretID, userID uint, reason string) (*models.AccessRequest, error) {
	if secretID == 0 || userID == 0 {
		return nil, fmt.Errorf("secret ID and user ID are required")
	}
	secret, err := c.storage.GetSecret(ctx, secretID)
	if err != nil {
		// A read FAULT is a retry answer, not "secret not found" (STORAGE-ERR-CLASS-4).
		if !isPositiveNotFound(err) {
			return nil, classifyReadError(err, "")
		}
		return nil, fmt.Errorf("secret %d not found: %w", secretID, err)
	}
	// #G82's sibling gap for this request shape: without this, any authenticated
	// user could call this in a tight loop and flood a secret with an unbounded
	// number of pending AccessRequest rows, each firing its own approver
	// notification (notifySecretAccessRequested below). Scoped to SecretID ==
	// secretID specifically (not just UserID+ProjectID) — RequestProjectAccess's
	// own dedup guard is scoped by (UserID, ProjectID) with SecretID == nil, a
	// disjoint request shape this one doesn't collide with. This read is the cheap
	// early refusal; the decision that holds under concurrency is the same check
	// inside the write transaction below (#5968). The storage read returns rows as
	// stored, so a request whose TTL lapsed is skipped by the check itself, not by
	// any lazy expiry on read (#5969).
	now := c.now().UTC()
	if _, err := refuseIfSecretAccessPending(ctx, c.storage, secret.ProjectID, secretID, userID, now); err != nil {
		return nil, err
	}
	expires := now.Add(accessRequestTTL)
	sid := secretID
	req := &models.AccessRequest{
		ProjectID: secret.ProjectID,
		UserID:    userID,
		SecretID:  &sid,
		State:     AccessRequestPending,
		Reason:    reason,
		ExpiresAt: &expires,
		CreatedAt: now,
	}
	// AUDIT-TX-3: the request and its access_request.secret_created row commit together.
	var created *models.AccessRequest
	if err := c.withAuditedMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
		// Decided again on the requester's row lock, as RequestProjectAccess does
		// (#5781, #5968): a request for the same (user, secret) that committed after
		// the read above makes this one fail, so at most one is pending and only one
		// approver notification goes out. On SQLite the write transaction is already
		// serialized, so the lock is a plain read there.
		if _, lerr := tx.LockUserForUpdate(ctx, userID); lerr != nil {
			return lerr
		}
		overdue, perr := refuseIfSecretAccessPending(ctx, tx, secret.ProjectID, secretID, userID, now)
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
		c.auditProjectScopedOn(ctx, tgt, "access_request.secret_created", userID, secret.ProjectID,
			fmt.Sprintf("user %d requested access to read secret %d (%s)", userID, secretID, secret.Name))
		return nil
	}); err != nil {
		if errors.Is(err, ErrSecretAccessRequestPending) {
			return nil, err // the same answer as the early refusal, not a create failure
		}
		return nil, fmt.Errorf("failed to create secret access request: %w", err)
	}
	c.runPostCommitNotification(ctx, "access_request.secret_created", userID, created, func() error {
		return c.notifySecretAccessRequested(ctx, created, secret)
	})
	return created, nil
}

// ErrAccessRequestNotFound is the uniform refusal of a secret access request the caller may not
// resolve and one that does not exist (AUTHZ-ORACLE-1). The text is unchanged: handlers match it.
var ErrAccessRequestNotFound = errors.New("access request not found")

// loadSecretAccessRequestForResolver loads requestID for approve/reject and checks
// the caller's admin authority at the request's own project BEFORE anything about
// the request is reported (AUTHZ-ORACLE-1). These routes carry no permission gate,
// so this check is their authorization; run after the kind, state, expiry and
// secret checks, as it used to be, it let any signed-in user learn from the
// refusal whether a request ID exists, whether it is secret-scoped, its state,
// whether it expired and whether its secret is gone (and the expiry path even
// wrote the row). A missing request and one the caller may not resolve now both
// answer "access request not found", the refusal GetSecretAccessRequest already
// gives. Approving read access to a "restricted" secret is at least as sensitive
// as granting a non-admin project role, so it carries the same admin-authority
// ceiling requireAuthorityForRole applies to an admin-role grant — there is no
// weaker "roles.assign"-shaped permission that fits (this grants no role at all).
// A failure to RESOLVE the caller's authority is returned as is: it fails closed
// and is not read as a refusal.
func (c *KeyorixCore) loadSecretAccessRequestForResolver(ctx context.Context, requestID, approverID uint) (*models.AccessRequest, error) {
	// A suspended or deprovisioned account may not resolve a request, even one that still
	// holds an admin role (the transports refuse it at authentication first; core did not).
	if err := c.requireActorActive(ctx, approverID); err != nil {
		return nil, err
	}
	notFound := ErrAccessRequestNotFound
	req, err := c.storage.GetAccessRequest(ctx, requestID)
	if err != nil {
		// A read FAULT is a retry answer; it is storage-wide, so it says nothing
		// about this request's existence (no oracle, AUTHZ-ORACLE-1).
		return nil, classifyReadErrorAs(err, ErrAccessRequestNotFound, notFound.Error())
	}
	if err := c.requireAccessRequestAuthorityAt(ctx, approverID, req.ProjectID); err != nil {
		if errors.Is(err, errAdminAuthorityRequired) {
			return nil, notFound
		}
		return nil, err
	}
	return req, nil
}

// ApproveSecretAccessRequest approves a pending secret-scoped access request,
// letting the classification gate above find it on the requester's next read.
// Unlike ApproveAccessRequestWithExpiry, no role is granted — approval only
// flips State to approved. Refuses (does not silently no-op) a request whose
// SecretID is nil: that is a project/role request and belongs to
// ApproveAccessRequestWithExpiry instead.
func (c *KeyorixCore) ApproveSecretAccessRequest(ctx context.Context, requestID, approverID uint) (*models.AccessRequest, error) {
	req, err := c.loadSecretAccessRequestForResolver(ctx, requestID, approverID)
	if err != nil {
		return nil, err
	}
	if req.SecretID == nil {
		return nil, fmt.Errorf("access request %d is a project/role request, not a secret-scoped one — use ApproveAccessRequestWithExpiry", requestID)
	}
	if req.State != AccessRequestPending {
		return nil, fmt.Errorf("only a pending request can be approved (state is %s)", req.State)
	}
	secret, err := c.storage.GetSecret(ctx, *req.SecretID)
	if err != nil {
		// A read FAULT is a retry answer, not "the secret is gone".
		return nil, classifyReadError(err, fmt.Sprintf("cannot approve: secret %d no longer exists", *req.SecretID))
	}
	// Mirrors ApproveAccessRequestWithExpiry's own lazy-expire-and-refuse (#277):
	// GetAccessRequest returns the row verbatim, so a request whose TTL already
	// lapsed is still State==pending until something reconciles it.
	if req.ExpiresAt != nil {
		// #1653: refuse a now that looks earlier than one this process has
		// already legitimately observed for an access-request approval --
		// see checkAccessRequestApprovalClockNotRegressed's doc comment.
		if err := c.checkAccessRequestApprovalClockNotRegressed(c.now()); err != nil {
			return nil, err
		}
		if c.now().After(*req.ExpiresAt) {
			req.State = AccessRequestExpired
			_, _ = c.storage.UpdateAccessRequest(ctx, req)
			return nil, fmt.Errorf("access request has expired")
		}
	}
	// Maker ≠ checker, same as the project/role flow.
	if approverID == req.UserID {
		return nil, fmt.Errorf("a requester cannot approve their own access request")
	}
	now := c.now()
	req.State = AccessRequestApproved
	req.ResolvedBy = approverID
	req.ResolvedAt = &now
	// AUDIT-TX-3: the approval grants read access to a restricted secret, so it and
	// its audit row commit together (fail closed).
	if err := txConflictFault(c.withAuditedMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
		// ADR-139: the approver's liveness again, on its locked row (actorActiveFence).
		if err := requireActorActiveInTx(ctx, tx, approverID); err != nil {
			return err
		}
		ok, uerr := tx.UpdateAccessRequest(ctx, req)
		if storage.IsSecretNotFound(uerr) {
			// The secret was deleted after the GetSecret above (CORE-ACTOR-RACE-1): the
			// storage write re-checks it under a lock and rolled the approval back, so
			// the delete's sweep cannot have missed it.
			return fmt.Errorf("cannot approve: secret %d no longer exists", *req.SecretID)
		}
		if uerr != nil {
			return fmt.Errorf("failed to update access request: %w", uerr)
		}
		if !ok {
			// The request stopped being pending between the read above and this write —
			// e.g. a concurrent withdraw won the race. Nothing was granted on this path
			// (no role, no side effect besides the row itself), so unlike the project/
			// role flow there is nothing to revert — just refuse (#277's pattern, the
			// no-grant-to-unwind case).
			return fmt.Errorf("access request is no longer pending (it was concurrently withdrawn or resolved)")
		}
		c.auditProjectScopedOn(ctx, tgt, "access_request.secret_approved", approverID, req.ProjectID,
			fmt.Sprintf("approved access request %d for user %d to read secret %d (%s)", req.ID, req.UserID, *req.SecretID, secret.Name))
		return nil
	})); err != nil {
		return nil, err
	}
	c.runPostCommitNotification(ctx, "access_request.secret_approved", approverID, req, func() error {
		return c.notifySecretAccessResolved(ctx, req, secret, true)
	})
	return req, nil
}

// GetSecretAccessRequest fetches a single secret-scoped access request,
// visible only to its requester or to someone holding admin authority at its
// project (the same ceiling ApproveSecretAccessRequest enforces). #G14-style
// anti-enumeration: a nonexistent request ID, a project/role request ID (nil
// SecretID — out of scope for this accessor), and a real secret-scoped
// request the caller may not see all yield the SAME "access request not
// found" error, so the response shape never confirms which case occurred.
func (c *KeyorixCore) GetSecretAccessRequest(ctx context.Context, requestID, actorID uint) (*models.AccessRequest, error) {
	notFound := ErrAccessRequestNotFound
	req, err := c.storage.GetAccessRequest(ctx, requestID)
	if err != nil {
		// A read FAULT is a retry answer, not "no such request" (ERR-FOLD-HANDLERS-1).
		return nil, classifyReadErrorAs(err, ErrAccessRequestNotFound, notFound.Error())
	}
	if req.SecretID == nil {
		return nil, notFound
	}
	if req.UserID == actorID {
		if !patAllowsOwnAccessRequest(ctx, req) {
			return nil, notFound
		}
		return req, nil
	}
	if err := c.requireAccessRequestAuthorityAt(ctx, actorID, req.ProjectID); err != nil {
		if errors.Is(err, errAdminAuthorityRequired) {
			return nil, notFound
		}
		// Resolving the caller's authority FAILED: not a refusal (same as
		// loadSecretAccessRequestForResolver). Still fails closed, nothing is returned.
		return nil, &storageReadFault{cause: err}
	}
	return req, nil
}

// RejectSecretAccessRequest rejects a pending secret-scoped access request,
// mirroring ApproveSecretAccessRequest's own authority ceiling
// (requireAdminAuthorityAt) rather than the project/role family's roles.assign
// HTTP-layer gate — RejectAccessRequest itself performs no authority check of
// its own (that family's HTTP handler is the only enforcement point today),
// which doesn't fit a secret-scoped route with no project ID in its URL to
// gate on. Reuses RejectAccessRequest's own state-transition/audit/notify
// logic unchanged once the ceiling has cleared, rather than re-deriving it.
func (c *KeyorixCore) RejectSecretAccessRequest(ctx context.Context, requestID, approverID, approverMachineID uint, reason string) (*models.AccessRequest, error) {
	req, err := c.loadSecretAccessRequestForResolver(ctx, requestID, approverID)
	if err != nil {
		return nil, err
	}
	if req.SecretID == nil {
		return nil, fmt.Errorf("access request %d is a project/role request, not a secret-scoped one", requestID)
	}
	if req.State != AccessRequestPending {
		return nil, fmt.Errorf("only a pending request can be rejected (state is %s)", req.State)
	}
	return c.rejectAccessRequest(ctx, req.ProjectID, requestID, approverID, approverMachineID, reason, true)
}

// ListSecretAccessRequestsForUser splits every secret-scoped access request
// visible to userID into two buckets: "mine" (userID is the requester,
// any state) and "pendingApproval" (still pending, userID holds admin
// authority at the request's project, and userID is not the requester — no
// self-approval listing). Iterates every project rather than requiring a
// project ID up front, mirroring RequestSecretAccess/ApproveSecretAccessRequest
// themselves, neither of which take one either. Bounded by this
// deployment's total project count, the same order of magnitude other
// cross-project admin views in this codebase already accept.
func (c *KeyorixCore) ListSecretAccessRequestsForUser(ctx context.Context, userID uint) (mine, pendingApproval []*models.AccessRequest, err error) {
	projects, err := c.storage.ListProjects(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to list projects: %w", err)
	}
	adminAt := make(map[uint]bool, len(projects))
	for _, p := range projects {
		rows, lerr := c.ListAccessRequests(ctx, p.ID)
		if lerr != nil {
			return nil, nil, fmt.Errorf("failed to list access requests for project %d: %w", p.ID, lerr)
		}
		for _, req := range rows {
			if req.SecretID == nil {
				continue
			}
			if req.UserID == userID {
				if patAllowsOwnAccessRequest(ctx, req) {
					mine = append(mine, req)
				}
				continue
			}
			if req.State != AccessRequestPending {
				continue
			}
			isAdmin, ok := adminAt[p.ID]
			if !ok {
				isAdmin = c.requireAccessRequestAuthorityAt(ctx, userID, p.ID) == nil
				adminAt[p.ID] = isAdmin
			}
			if isAdmin {
				pendingApproval = append(pendingApproval, req)
			}
		}
	}
	return mine, pendingApproval, nil
}

// accessRequestApprovalClockRegressionTolerance bounds how far now may read
// EARLIER than accessRequestApprovalWatermark before
// checkAccessRequestApprovalClockNotRegressed refuses an approval. Same
// value and rationale as secretExpiryClockRegressionTolerance (versions.go,
// #1632).
const accessRequestApprovalClockRegressionTolerance = 30 * time.Second

// checkAccessRequestApprovalClockNotRegressed refuses to trust now for an
// access-request approval's lazy-expire-and-refuse check if it looks
// EARLIER than a time this process has already legitimately observed for
// this same check (#1653, follow-up to #1632). Shared between
// ApproveSecretAccessRequest (this file) and ApproveAccessRequestWithExpiry
// (invitations.go) -- the same "is this access request's TTL still live"
// question, reached via two entry points, mirroring #1638's
// consumeClockWatermark being shared between ConsumeMFAChallenge and
// ConsumeWebAuthnSession. Both callers' expiry check binds a fresh c.now()
// directly against a DB-loaded ExpiresAt with no seam — a host clock
// stepped backward past a request's real expiry would let an approver
// approve a request that should have already lapsed. Reuses the exact same
// refusal text both callers' own expiry check already returns
// ("access request has expired"), not a distinct message, so a caller
// cannot use it as an oracle confirming clock manipulation had an effect.
// .UTC() strips any monotonic clock reading now carries — see
// authEffectiveNow's doc comment (auth.go) for why an unstripped comparison
// here would never actually detect a backward wall-clock step.
func (c *KeyorixCore) checkAccessRequestApprovalClockNotRegressed(now time.Time) error {
	now = now.UTC()
	c.accessRequestApprovalWatermarkMu.Lock()
	defer c.accessRequestApprovalWatermarkMu.Unlock()
	if !c.accessRequestApprovalWatermark.IsZero() && now.Before(c.accessRequestApprovalWatermark.Add(-accessRequestApprovalClockRegressionTolerance)) {
		return fmt.Errorf("access request has expired")
	}
	if now.After(c.accessRequestApprovalWatermark) {
		c.accessRequestApprovalWatermark = now
	}
	return nil
}

// notifySecretAccessRequested alerts the project's approvers of a new
// secret-scoped access request, mirroring notifyAccessRequested but naming the
// secret rather than a suggested role (there isn't one on this path).
//
// Called AFTER RequestSecretAccess has already committed the AccessRequest row,
// so it runs under runPostCommitNotification: a panic in recipient resolution or
// CreateNotification must not propagate past the committed write and report the
// request as failed (docs/findings/2026-09-24-FINDING-secret-access-request-notify-panic.md,
// #3075). Every failure is returned for it to log and audit.
func (c *KeyorixCore) notifySecretAccessRequested(ctx context.Context, req *models.AccessRequest, secret *models.SecretNode) error {
	var errs []error
	recipients, rerr := c.projectAdminRecipients(ctx, req.ProjectID)
	if rerr != nil {
		errs = append(errs, fmt.Errorf("resolve project %d admins (%d resolved), some admins may not be notified: %w", req.ProjectID, len(recipients), rerr))
	}
	pid := req.ProjectID
	link := fmt.Sprintf("/projects/%d", req.ProjectID)
	// Notify whoever WAS resolved even when part of the resolution failed.
	for _, uid := range recipients {
		if uid == req.UserID {
			continue
		}
		errs = append(errs, c.notifyChecked(ctx, uid, NotificationAccessRequested,
			"New secret access request",
			fmt.Sprintf("User %d requested access to read secret %q.", req.UserID, secret.Name),
			&pid, link, models.NotificationSeverityNone))
	}
	return errors.Join(errs...)
}

// notifySecretAccessResolved tells the requester their secret-scoped request was
// approved/rejected, mirroring notifyAccessResolved.
// Run it under runPostCommitNotification, which records a returned error.
func (c *KeyorixCore) notifySecretAccessResolved(ctx context.Context, req *models.AccessRequest, secret *models.SecretNode, approved bool) error {
	pid := req.ProjectID
	link := fmt.Sprintf("/projects/%d", req.ProjectID)
	if approved {
		return c.notifyChecked(ctx, req.UserID, NotificationAccessApproved,
			"Secret access request approved",
			fmt.Sprintf("Your request to read secret %q was approved.", secret.Name),
			&pid, link, models.NotificationSeverityNone)
	}
	return c.notifyChecked(ctx, req.UserID, NotificationAccessRejected,
		"Secret access request rejected",
		fmt.Sprintf("Your request to read secret %q was rejected.", secret.Name),
		&pid, link, models.NotificationSeverityNone)
}
