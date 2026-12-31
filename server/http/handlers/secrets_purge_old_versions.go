// secrets_purge_old_versions.go — POST /api/v1/secrets/{id}/versions/purge-old, the
// operator command that removes every version of a secret except the current one
// after a leaked value (INFOSEC-VERSION-RETENTION-1). Rotation alone keeps the old
// value as a version; this ends its life in the database. Backups and archives
// taken earlier still hold it.
package handlers

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/server/middleware"
)

// purgeOldVersionsWire is the response: how many versions went and which stayed.
type purgeOldVersionsWire struct {
	Removed        int64 `json:"removed"`
	CurrentVersion int   `json:"current_version"`
}

// PurgeOldSecretVersions handles POST /api/v1/secrets/{id}/versions/purge-old. The
// body must be {"confirm": true}: the removal cannot be undone. Route-gated on
// secrets.write with SecretActionRotate (what rotating the secret needs); core
// re-checks the gate and writes secret.old_versions_purged with the count in the
// removal's transaction. Under a deployment-wide legal hold nothing is removed and
// the answer is 409.
func (h *SecretHandler) PurgeOldSecretVersions(w http.ResponseWriter, r *http.Request) {
	userCtx := middleware.GetUserFromContext(r.Context())
	if userCtx == nil {
		h.sendError(w, "Unauthorized", errUserContext, http.StatusUnauthorized, nil)
		return
	}
	id, err := strconv.ParseUint(chi.URLParam(r, "id"), 10, 32)
	if err != nil {
		h.sendError(w, "BadRequest", errInvalidSecretID, http.StatusBadRequest, nil)
		return
	}
	var reqBody struct {
		Confirm bool `json:"confirm"`
	}
	if err := json.NewDecoder(r.Body).Decode(&reqBody); err != nil {
		h.sendError(w, "InvalidJSON", "Invalid JSON in request body", http.StatusBadRequest, nil)
		return
	}
	if !reqBody.Confirm {
		h.sendError(w, "ValidationError", `removing old versions cannot be undone; send {"confirm": true}`, http.StatusBadRequest, nil)
		return
	}
	removed, current, err := h.coreService.PurgeOldSecretVersions(secretMutationAuditContext(r, userCtx), uint(id), userCtx.UserID, userCtx.Username)
	if err != nil {
		if sendAuditUnavailable(w, err) { // the row could not be written: nothing removed (503)
			return
		}
		switch {
		case isSecretNotFound(err):
			h.sendError(w, "NotFound", err.Error(), http.StatusNotFound, nil)
		case errors.Is(err, core.ErrPermissionDenied):
			h.sendError(w, "Forbidden", "Insufficient permissions", http.StatusForbidden, nil)
		case errors.Is(err, core.ErrLegalHoldActive): // a hard delete under a legal hold: nothing removed (409)
			h.sendError(w, "ConflictError", "refusing to purge: a deployment-wide legal hold is active", http.StatusConflict, nil)
		default:
			log.Printf("purge old versions of secret %d: unexpected error: %v", uint(id), err)
			h.sendError(w, "InternalError", "Failed to remove old versions", http.StatusInternalServerError, nil)
		}
		return
	}
	h.sendSuccess(w, purgeOldVersionsWire{Removed: removed, CurrentVersion: current}, "Old versions removed")
}
