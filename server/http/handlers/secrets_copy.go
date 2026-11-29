// secrets_copy.go — CopySecret handler: copy a secret into another environment.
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

// CopySecret handles POST /api/v1/secrets/{id}/copy with {"environment_id":N,"name":"…"}
// — creates a new secret in the target environment (same project) with the source's
// value and metadata. The route gates secrets.read on the source ({id}); this handler
// additionally authorizes secrets.write at the target environment's scope, so the
// caller must be allowed both to read the source and to create in the target.
func (h *SecretHandler) CopySecret(w http.ResponseWriter, r *http.Request) {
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
		EnvironmentID uint   `json:"environment_id"`
		Name          string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&reqBody); err != nil {
		h.sendError(w, "BadRequest", "Invalid request body", http.StatusBadRequest, nil)
		return
	}
	if reqBody.EnvironmentID == 0 {
		h.sendError(w, "BadRequest", "environment_id is required", http.StatusBadRequest, nil)
		return
	}

	// Authorize creating in the target environment (same project as the source).
	source, err := h.coreService.GetSecret(r.Context(), uint(id))
	if err != nil {
		// Missing or expired: the same 404 as before. A storage failure is not
		// "no such secret".
		if !isSecretNotFound(err) && !errors.Is(err, core.ErrSecretExpired) {
			// A read fault is a retry answer (503), not an internal error: the copy was not applied.
			if sendStorageUnavailable(w, core.ReadFault(err)) {
				return
			}
			log.Printf("Error reading secret %d for copy: %v", id, err) // NOSONAR
			h.sendError(w, "InternalError", clientSafe(err), http.StatusInternalServerError, nil)
			return
		}
		h.sendError(w, "NotFound", "Secret not found", http.StatusNotFound, nil)
		return
	}
	scope := core.Scope{ProjectID: source.ProjectID, EnvironmentID: reqBody.EnvironmentID}
	allowed, aerr := h.coreService.AuthorizePrincipal(r.Context(), userCtx.ActorKind(), userCtx.PrincipalID(), "secrets.write", scope)
	if refuseUnlessAuthorized(w, r, allowed, aerr, func() {
		h.sendError(w, "Forbidden", "Insufficient permissions for the target environment", http.StatusForbidden, nil)
	}) {
		return
	}

	created, err := h.coreService.CopySecret(r.Context(), uint(id), reqBody.EnvironmentID, reqBody.Name, userCtx.Username, userCtx.UserID, clientIP(r), r.Header.Get("User-Agent"))
	if err != nil {
		// The copy's audit row could not be written: nothing was created (503).
		if sendAuditUnavailable(w, err) {
			return
		}
		// A read fault is a retry answer (503): the copy was not applied.
		if sendStorageUnavailable(w, err) {
			return
		}
		if h.trySendSecretSizeError(w, err) {
			return
		}
		// The caller read the source above (read permission is established), so a
		// suspended / max-reads-exhausted / outside-schedule refusal is answered with
		// its stable code and status instead of falling through to the 500 default.
		if h.sendSecretReadRefusal(w, err) {
			return
		}
		msg := err.Error()
		status := http.StatusInternalServerError
		switch {
		case isSecretNotFound(err):
			status = http.StatusNotFound
		case errors.Is(err, core.ErrSecretInvalidInput), errors.Is(err, core.ErrSecretTargetInvalid), errors.Is(err, core.ErrSecretAlreadyExists):
			status = http.StatusBadRequest
		case isPermissionRefusal(err):
			status = http.StatusForbidden
		default:
			log.Printf("Error copying secret %d to environment %d: %v", id, reqBody.EnvironmentID, err) // NOSONAR
			msg = clientSafe(err)
		}
		h.sendError(w, "Error", msg, status, nil)
		return
	}
	h.sendSuccess(w, newSecretNodeWire(created), "Secret copied")
}
