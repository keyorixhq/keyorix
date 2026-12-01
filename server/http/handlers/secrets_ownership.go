// secrets_ownership.go — TransferOwnership handler: hand a secret's ownership to
// another user (the only principal that can manage/share it).
package handlers

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/server/middleware"
)

// TransferOwnership handles POST /api/v1/secrets/{id}/transfer-ownership with body
// {"new_owner_id": N}. Scoped secrets.write is enforced by the router; the core layer
// then requires the caller to be the current owner (or the owner to be gone).
func (h *SecretHandler) TransferOwnership(w http.ResponseWriter, r *http.Request) {
	userCtx := middleware.GetUserFromContext(r.Context())
	if userCtx == nil {
		h.sendError(w, "Unauthorized", "User context not found", http.StatusUnauthorized, nil)
		return
	}
	id, err := strconv.ParseUint(chi.URLParam(r, "id"), 10, 32)
	if err != nil {
		h.sendError(w, "BadRequest", "Invalid secret ID", http.StatusBadRequest, nil)
		return
	}
	var reqBody struct {
		// The `validate:"required"` tag here is decorative: this handler never
		// calls h.validator.Validate, relying instead on the manual == 0
		// check below (see the same note in secrets_versions.go, #347).
		NewOwnerID uint `json:"new_owner_id" validate:"required"`
	}
	if err := json.NewDecoder(r.Body).Decode(&reqBody); err != nil {
		h.sendError(w, "InvalidJSON", "Invalid JSON in request body", http.StatusBadRequest, nil)
		return
	}
	if reqBody.NewOwnerID == 0 {
		h.sendError(w, "ValidationError", "new_owner_id is required", http.StatusBadRequest, nil)
		return
	}

	secret, err := h.coreService.TransferSecretOwnership(r.Context(), uint(id), reqBody.NewOwnerID, userCtx.UserID, userCtx.ActorKind())
	if err != nil {
		if sendAuditUnavailable(w, err) || sendStorageUnavailable(w, err) { // the row could not be written, or the acting account could not be read: nothing changed (503)
			return
		}
		switch {
		case isSecretNotFound(err), storage.IsUserNotFound(err):
			h.sendError(w, "NotFound", err.Error(), http.StatusNotFound, nil)
		case errors.Is(err, core.ErrSecretNotOwner):
			h.sendError(w, "Forbidden", "Only the current owner can transfer this secret", http.StatusForbidden, nil)
		case isPermissionRefusal(err):
			h.sendError(w, "Forbidden", err.Error(), http.StatusForbidden, nil)
		case errors.Is(err, core.ErrSecretInvalidInput):
			h.sendError(w, "ValidationError", err.Error(), http.StatusBadRequest, nil)
		default:
			h.sendError(w, "InternalError", "Failed to transfer ownership", http.StatusInternalServerError, nil)
		}
		return
	}
	h.sendSuccess(w, newSecretNodeWire(secret), "Secret ownership transferred")
}
