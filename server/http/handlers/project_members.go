package handlers

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/server/errclass"
)

// ListProjectMembers handles GET /api/v1/projects/{id}/members
func (h *CatalogHandler) ListProjectMembers(w http.ResponseWriter, r *http.Request) {
	id, ok := mustParseProjectID(w, r)
	if !ok {
		return
	}
	members, err := h.coreService.ListProjectMembers(r.Context(), id)
	if err != nil {
		log.Printf("Error listing project %d members: %v", id, err)
		sendError(w, "Error", clientSafe(err), http.StatusInternalServerError, nil)
		return
	}
	sendSuccess(w, map[string]any{"members": members}, "")
}

// GetProjectAccessReview handles GET /api/v1/projects/{id}/access-review — the
// role-based access recertification report (ISO 27001 A.5.18): every project-scoped
// role grant whose role confers a secrets.* permission, with the highest action.
func (h *CatalogHandler) GetProjectAccessReview(w http.ResponseWriter, r *http.Request) {
	id, ok := mustParseProjectID(w, r)
	if !ok {
		return
	}
	report, err := h.coreService.GenerateProjectAccessReview(r.Context(), id)
	if err != nil {
		log.Printf("Error generating access review for project %d: %v", id, err)
		if sendStorageUnavailable(w, err) {
			return
		}
		sendError(w, "Error", clientSafe(err), http.StatusInternalServerError, nil)
		return
	}
	// #453: degraded/degraded_reasons must reach API consumers — a report whose
	// dormant-access annotation silently failed would otherwise look identical to
	// one where every entry genuinely has no recorded access.
	sendSuccess(w, map[string]any{
		"entries":          report.Entries,
		"count":            len(report.Entries),
		"degraded":         report.Degraded,
		"degraded_reasons": report.DegradedReasons,
		// The look-back of every entry's last_used_at (the recertification period):
		// an absent last_used_at means no activity within this many days.
		"activity_window_days": report.ActivityWindowDays,
	}, "")
}

// accessReviewDecisionBody is the request body for a recertification decision on
// one access-review entry (revoke or attest). It mirrors the AccessReviewEntry the
// review returned, identifying the grant to act on.
type accessReviewDecisionBody struct {
	Source        string `json:"source"`
	PrincipalType string `json:"principal_type"`
	PrincipalID   uint   `json:"principal_id"`
	RoleID        uint   `json:"role_id"`
	EnvironmentID uint   `json:"environment_id"`
	SecretID      uint   `json:"secret_id"`
}

// decodeAccessReviewDecision parses the project ID, acting reviewer and decision
// body shared by the revoke and attest handlers. It writes the error response and
// returns ok=false on any failure.
func (h *CatalogHandler) decodeAccessReviewDecision(w http.ResponseWriter, r *http.Request) (uint, uint, core.AccessReviewDecision, bool) {
	id, ok := mustParseProjectID(w, r)
	if !ok {
		return 0, 0, core.AccessReviewDecision{}, false
	}
	userCtx, ok := mustGetUser(w, r)
	if !ok {
		return 0, 0, core.AccessReviewDecision{}, false
	}
	var body accessReviewDecisionBody
	if !mustDecodeBody(w, r, &body) {
		return 0, 0, core.AccessReviewDecision{}, false
	}
	if body.Source == "" {
		sendError(w, "ValidationError", "source is required", http.StatusBadRequest, nil)
		return 0, 0, core.AccessReviewDecision{}, false
	}
	return id, userCtx.UserID, core.AccessReviewDecision{
		Source:        body.Source,
		PrincipalType: body.PrincipalType,
		PrincipalID:   body.PrincipalID,
		RoleID:        body.RoleID,
		EnvironmentID: body.EnvironmentID,
		SecretID:      body.SecretID,
	}, true
}

// RevokeProjectAccessReview handles POST /api/v1/projects/{id}/access-review/revoke
// — close the recertification loop by removing the grant identified in the body (a
// role assignment or a share). Gated by roles.assign at the project scope.
func (h *CatalogHandler) RevokeProjectAccessReview(w http.ResponseWriter, r *http.Request) {
	projectID, actorID, decision, ok := h.decodeAccessReviewDecision(w, r)
	if !ok {
		return
	}
	if err := h.coreService.RevokeAccessReviewGrant(r.Context(), actorID, projectID, decision); err != nil {
		// Through the shared classifier (#4132 OPENAPI-STATEFUL-8): a grant the
		// principal does not hold (storage.ErrRoleNotAssigned) is 404 like every
		// other absent target; the independent-reviewer refusal is 403, not the 400
		// the word "required" used to give it (decided 2026-11-13); validation 400.
		answerCoreError(w, r, err, coreErrorAnswer{op: fmt.Sprintf("revoking access-review grant for project %d", projectID),
			texts: accessReviewErrorTexts(err)})
		return
	}
	sendSuccess(w, nil, "Access revoked")
}

// accessReviewErrorTexts keeps the access-review routes' texts: core's own words for a
// typed not-found (the translated "not found: <what>") and for a refusal; a grant the
// principal does not hold gets a fixed text instead of the storage layer's wrapping.
func accessReviewErrorTexts(err error) coreErrorTexts {
	notFound := "The grant to revoke is not held by this principal, or was already revoked"
	if errors.Is(err, core.ErrAccessReviewNotFound) {
		notFound = err.Error()
	}
	return coreErrorTexts{
		errclass.NotFound:         notFound,
		errclass.PermissionDenied: err.Error(),
	}
}

// AttestProjectAccessReview handles POST /api/v1/projects/{id}/access-review/attest
// — certify the grant in the body was reviewed and kept (audit-only, the evidence
// of recertification). Gated by roles.read at the project scope.
func (h *CatalogHandler) AttestProjectAccessReview(w http.ResponseWriter, r *http.Request) {
	projectID, actorID, decision, ok := h.decodeAccessReviewDecision(w, r)
	if !ok {
		return
	}
	if err := h.coreService.AttestAccessReviewGrant(r.Context(), actorID, projectID, decision); err != nil {
		answerCoreError(w, r, err, coreErrorAnswer{op: fmt.Sprintf("attesting access-review grant for project %d", projectID),
			texts: accessReviewErrorTexts(err)})
		return
	}
	sendSuccess(w, nil, "Access attested")
}

// AddProjectMember handles POST /api/v1/projects/{id}/members
func (h *CatalogHandler) AddProjectMember(w http.ResponseWriter, r *http.Request) {
	userCtx, ok := mustGetUser(w, r)
	if !ok {
		return
	}
	id, ok := mustParseProjectID(w, r)
	if !ok {
		return
	}
	var body struct {
		UserID uint   `json:"user_id"`
		Role   string `json:"role"`
	}
	if !mustDecodeBody(w, r, &body) {
		return
	}
	if body.UserID == 0 || body.Role == "" {
		sendError(w, "ValidationError", "user_id and role are required", http.StatusBadRequest, nil)
		return
	}
	ctx := r.Context()
	if userCtx.ActorKind() == core.ActorTypeMachine {
		// A genuine, directly-authenticated machine actor adding this member as
		// itself (not a /system proxy relay) -- tag ctx so
		// requireGranterHoldsRolePermissions checks ITS real permissions instead
		// of unconditionally refusing. See that function's doc (authzdiff
		// cross-layer differential harness waiver known-06, historical name D6).
		ctx = core.WithSelfMachineGranter(ctx, userCtx.PrincipalID())
	}
	if err := h.coreService.AddProjectMember(ctx, userCtx.UserID, id, body.UserID, body.Role, userCtx.ActorKind() == core.ActorTypeMachine); err != nil {
		if sendAuditUnavailable(w, err) {
			return
		}
		if sendRoleScopeError(w, err) {
			return
		}
		status := http.StatusInternalServerError
		msg := err.Error()
		switch {
		case strings.Contains(msg, errDomainNotAllowed), errors.Is(err, core.ErrPermissionDenied):
			// The latter is requireGranterHoldsRolePermissions' escalation-by-proxy
			// ceiling refusal (e.g. the WithSelfMachineGranter-gated machine-actor
			// case just above) -- found missing here, unlike UpdateProjectMember's
			// identical switch just below, while fixing authzdiff known-06/D6.
			status = http.StatusForbidden
		case errors.Is(err, storage.ErrUserNotFound):
			status, msg = http.StatusNotFound, errUserNotFound
		case strings.Contains(msg, "already"):
			status = http.StatusConflict
		case strings.Contains(msg, "unknown role"):
			status = http.StatusBadRequest
		case errors.Is(err, storage.ErrParentDeleted):
			// The store refuses a grant at a missing or soft-deleted project inside
			// the grant's own transaction (INFOSEC-LIVENESS-RECHECK-1, C13).
			status, msg = http.StatusConflict, errGrantScopeGone
		default:
			log.Printf("Error adding member to project %d: %v", id, err)
			msg = clientSafe(err)
		}
		sendError(w, "Error", msg, status, nil)
		return
	}
	sendCreated(w, nil, "Member added")
}

// UpdateProjectMember handles PUT /api/v1/projects/{id}/members/{userId}
func (h *CatalogHandler) UpdateProjectMember(w http.ResponseWriter, r *http.Request) {
	userCtx, ok := mustGetUser(w, r)
	if !ok {
		return
	}
	id, ok := mustParseProjectID(w, r)
	if !ok {
		return
	}
	userID, err := strconv.ParseUint(chi.URLParam(r, "userId"), 10, 32)
	if err != nil {
		sendError(w, "InvalidParameter", "Invalid user ID", http.StatusBadRequest, nil)
		return
	}
	var body struct {
		Role string `json:"role"`
	}
	if !mustDecodeBody(w, r, &body) {
		return
	}
	if body.Role == "" {
		sendError(w, "ValidationError", "role is required", http.StatusBadRequest, nil)
		return
	}
	ctx := r.Context()
	if userCtx.ActorKind() == core.ActorTypeMachine {
		// Same self-machine-granter tag as AddProjectMember above (authzdiff
		// cross-layer differential harness waiver known-06, historical name D6).
		ctx = core.WithSelfMachineGranter(ctx, userCtx.PrincipalID())
	}
	if err := h.coreService.SetProjectMemberRole(ctx, userCtx.UserID, id, uint(userID), body.Role, userCtx.ActorKind() == core.ActorTypeMachine); err != nil {
		if sendAuditUnavailable(w, err) {
			return
		}
		if sendPartialMutation(w, err) {
			log.Printf("Member role change for %d on project %d partially applied: %v", userID, id, err)
			return // the other roles were removed, the new one was not granted (#3488)
		}
		if sendStorageUnavailable(w, err) {
			return // a grant-ceiling read failed before anything committed (#3938): retry
		}
		if sendRoleScopeError(w, err) {
			return
		}
		status := http.StatusInternalServerError
		msg := err.Error()
		switch {
		case strings.Contains(msg, errDomainNotAllowed), errors.Is(err, core.ErrPermissionDenied):
			status = http.StatusForbidden
		case errors.Is(err, storage.ErrUserNotFound):
			status, msg = http.StatusNotFound, errUserNotFound
		case strings.Contains(msg, "unknown role"):
			status = http.StatusBadRequest
		case strings.Contains(msg, "last administrator"):
			status = http.StatusConflict
		case errors.Is(err, storage.ErrParentDeleted):
			status, msg = http.StatusConflict, errGrantScopeGone // as AddProjectMember above (C13)
		default:
			log.Printf("Error updating role for member %d on project %d: %v", userID, id, err)
			msg = clientSafe(err)
		}
		sendError(w, "Error", msg, status, nil)
		return
	}
	sendSuccess(w, nil, "Member role updated")
}

// RemoveProjectMember handles DELETE /api/v1/projects/{id}/members/{userId}
func (h *CatalogHandler) RemoveProjectMember(w http.ResponseWriter, r *http.Request) {
	id, ok := mustParseProjectID(w, r)
	if !ok {
		return
	}
	userID, err := strconv.ParseUint(chi.URLParam(r, "userId"), 10, 32)
	if err != nil {
		sendError(w, "InvalidParameter", "Invalid user ID", http.StatusBadRequest, nil)
		return
	}
	userCtx, ok := mustGetUser(w, r)
	if !ok {
		return
	}
	if err := h.coreService.RemoveProjectMember(r.Context(), userCtx.UserID, id, uint(userID)); err != nil {
		status := http.StatusInternalServerError
		msg := err.Error()
		switch {
		case strings.Contains(msg, "not a member"):
			status = http.StatusNotFound
		case strings.Contains(msg, "last administrator"):
			status = http.StatusConflict
		default:
			log.Printf("Error removing member %d from project %d: %v", userID, id, err)
			msg = clientSafe(err)
		}
		sendError(w, "Error", msg, status, nil)
		return
	}
	sendSuccess(w, nil, "Member removed")
}
