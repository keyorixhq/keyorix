// folders_handler.go — FolderHandler: create, list, and delete folder nodes.
//
// Routes (under /api/v1/folders):
//
//	POST   /              — create a folder (body: {name, project_id, environment_id, parent_id?})
//	GET    /              — list folders (?project_id=N&parent_id=M)
//	DELETE /{id}          — soft-delete a folder
package handlers

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"
	"github.com/keyorixhq/keyorix/internal/core"
	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/server/errclass"
	"github.com/keyorixhq/keyorix/server/middleware"
	"github.com/keyorixhq/keyorix/server/validation"
)

// FolderHandler handles folder-node HTTP requests.
type FolderHandler struct {
	coreService *core.KeyorixCore
	validator   *validation.Validator
}

// NewFolderHandler creates a new FolderHandler.
func NewFolderHandler(coreService *core.KeyorixCore) *FolderHandler {
	return &FolderHandler{
		coreService: coreService,
		validator:   validation.NewValidator(),
	}
}

func (h *FolderHandler) sendSuccess(w http.ResponseWriter, data any, message string) {
	w.Header().Set(hdrContentType, mimeApplicationJSON)
	w.Header().Set(hdrXContentTypeOptions, "nosniff")
	if err := encodeJSONResponse(w, SuccessResponse{Success: true, Data: data, Message: message}); err != nil {
		log.Printf("Error encoding folder JSON response: %v", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
	}
}

func (h *FolderHandler) sendError(w http.ResponseWriter, errorType, message string, statusCode int, details any) {
	w.Header().Set(hdrContentType, mimeApplicationJSON)
	w.Header().Set(hdrXContentTypeOptions, "nosniff")
	w.WriteHeader(statusCode)
	if err := encodeJSONResponse(w, ErrorResponse{
		Error:   errorType,
		Message: message,
		Code:    statusCode,
		Details: details,
	}); err != nil {
		log.Printf("Error encoding folder JSON error response: %v", err)
	}
}

// CreateFolder handles POST /api/v1/folders.
// Authorization is done in-handler (same pattern as CreateSecret) because the
// create route carries no path scope — scope comes from the request body.
func (h *FolderHandler) CreateFolder(w http.ResponseWriter, r *http.Request) {
	userCtx, ok := mustGetUser(w, r)
	if !ok {
		return
	}

	var reqBody struct {
		Name          string `json:"name"`
		ProjectID     uint   `json:"project_id"`
		EnvironmentID uint   `json:"environment_id"`
		ParentID      *uint  `json:"parent_id,omitempty"`
	}
	if !mustDecodeBody(w, r, &reqBody) {
		return
	}

	if reqBody.Name == "" {
		h.sendError(w, "ValidationError", "name is required", http.StatusBadRequest, nil)
		return
	}
	if reqBody.ProjectID == 0 {
		h.sendError(w, "ValidationError", "project_id is required", http.StatusBadRequest, nil)
		return
	}
	if reqBody.EnvironmentID == 0 {
		h.sendError(w, "ValidationError", "environment_id is required", http.StatusBadRequest, nil)
		return
	}

	// Authorize at the project/environment scope from the body.
	scope := core.Scope{ProjectID: reqBody.ProjectID, EnvironmentID: reqBody.EnvironmentID}
	allowed, aerr := h.coreService.AuthorizePrincipal(r.Context(), userCtx.ActorKind(), userCtx.PrincipalID(), permSecretsWrite, scope)
	if refuseUnlessAuthorized(w, r, allowed, aerr, func() {
		h.sendError(w, "Forbidden", "Insufficient permissions", http.StatusForbidden, nil)
	}) {
		return
	}
	// Per-project MFA policy (ADR-037).
	if middleware.RefuseProjectMFA(w, r, h.coreService, scope.ProjectID) {
		return
	}

	folder, err := h.coreService.CreateFolder(r.Context(), userCtx.UserID, reqBody.Name, reqBody.ProjectID, reqBody.EnvironmentID, reqBody.ParentID)
	if err != nil {
		// Through the shared classifier: a validation refusal is 400 by sentinel
		// (core.ErrSecretInvalidInput) in every locale, not by the word "validation"
		// in the English text (#4132 OPENAPI-STATEFUL-3); the two not-found shapes
		// keep their texts.
		notFound := "Environment not found"
		if corestorage.IsSecretNotFound(err) {
			notFound = "Parent folder not found"
		}
		answerCoreError(w, r, err, coreErrorAnswer{op: "creating folder", texts: coreErrorTexts{
			errclass.NotFound: notFound,
			errclass.Internal: "Failed to create folder",
			errclass.Conflict: "A secret or folder with that name already exists in the environment",
		}})
		return
	}

	w.Header().Set(hdrContentType, mimeApplicationJSON)
	w.Header().Set(hdrXContentTypeOptions, "nosniff")
	w.WriteHeader(http.StatusCreated)
	if err := encodeJSONResponse(w, SuccessResponse{Success: true, Data: newSecretNodeWire(folder), Message: "Folder created"}); err != nil {
		log.Printf("Error encoding created folder: %v", err)
	}
}

// ListFolders handles GET /api/v1/folders.
// Scope is enforced via the RequireScopedPermission middleware using the
// project_id query parameter (same convention as ListSecrets).
func (h *FolderHandler) ListFolders(w http.ResponseWriter, r *http.Request) {
	if middleware.GetUserFromContext(r.Context()) == nil {
		h.sendError(w, "Unauthorized", errUserContext, http.StatusUnauthorized, nil)
		return
	}

	var projectID uint
	if pidStr := r.URL.Query().Get("project_id"); pidStr != "" {
		v, err := strconv.ParseUint(pidStr, 10, 32)
		if err != nil {
			h.sendError(w, "ValidationError", "invalid project_id", http.StatusBadRequest, nil)
			return
		}
		projectID = uint(v)
	}

	var parentID *uint
	if pidStr := r.URL.Query().Get("parent_id"); pidStr != "" {
		v, err := strconv.ParseUint(pidStr, 10, 32)
		if err != nil {
			h.sendError(w, "ValidationError", "invalid parent_id", http.StatusBadRequest, nil)
			return
		}
		pid := uint(v)
		parentID = &pid
	}

	page := 1
	pageSize := 20
	if p, err := strconv.Atoi(r.URL.Query().Get("page")); err == nil && p > 0 {
		page = p
	}
	if ps, err := strconv.Atoi(r.URL.Query().Get("page_size")); err == nil && ps > 0 && ps <= 100 {
		pageSize = ps
	}

	folders, total, err := h.coreService.ListFolders(r.Context(), projectID, parentID, page, pageSize)
	if err != nil {
		log.Printf("Error listing folders: %v", err)
		h.sendError(w, "InternalError", "Failed to list folders", http.StatusInternalServerError, nil)
		return
	}
	// Without project_id the list spans every project and the scope gate ran at project
	// 0 (no MFA): apply the per-project MFA policy over the folders' projects (#G17).
	if refuseRowsProjectMFA(w, r, h.coreService, folders, func(f *models.SecretNode) uint {
		if f == nil {
			return 0
		}
		return f.ProjectID
	}) {
		return
	}

	w.Header().Set("X-Total-Count", fmt.Sprintf("%d", total))
	h.sendSuccess(w, newSecretNodeWireList(folders), "")
}

// DeleteFolder handles DELETE /api/v1/folders/{id}.
// Authorization is performed by the RequireScopedPermission middleware using
// the folder node's own project/environment scope.
func (h *FolderHandler) DeleteFolder(w http.ResponseWriter, r *http.Request) {
	userCtx, ok := mustGetUser(w, r)
	if !ok {
		return
	}

	idStr := chi.URLParam(r, "id")
	id, err := strconv.ParseUint(idStr, 10, 32)
	if err != nil {
		h.sendError(w, "InvalidParameter", "invalid folder ID", http.StatusBadRequest, nil)
		return
	}

	// Verify the node is actually a folder before deleting.
	node, err := h.coreService.GetSecret(r.Context(), uint(id))
	if err != nil {
		// A read FAULT is 503, not "Folder not found"; a missing or expired node keeps
		// the 404 (core.ReadFault is nil for a true not-found).
		if !errors.Is(err, core.ErrSecretExpired) && sendStorageUnavailable(w, core.ReadFault(err)) {
			return
		}
		h.sendError(w, "NotFound", "Folder not found", http.StatusNotFound, nil)
		return
	}
	if node.IsSecret {
		h.sendError(w, "ValidationError", "node is a secret, not a folder", http.StatusBadRequest, nil)
		return
	}

	// Folders (IsSecret=false SecretNode rows) go through the same core delete as
	// /secrets/{id}, and get the same secret.deleted row (F3, audit-completeness
	// campaign), committed in the delete's transaction (AUDIT-MUTATION-TX-1).
	if err := h.coreService.DeleteSecretWithPermissionCheck(secretMutationAuditContext(r, userCtx), uint(id), userCtx.UserID); err != nil {
		log.Printf("Error deleting folder %d: %v", id, err)
		if sendAuditUnavailable(w, err) { // the row could not be written: nothing changed (503)
			return
		}
		h.sendError(w, "InternalError", "Failed to delete folder", http.StatusInternalServerError, nil)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}
