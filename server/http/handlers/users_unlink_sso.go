package handlers

import (
	"errors"
	"log"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/core/storage"
)

// UnlinkUserSSO handles POST /api/v1/users/{id}/unlink-sso (INFOSEC-SSO-BINDING-1).
func UnlinkUserSSO(w http.ResponseWriter, r *http.Request) {
	if defaultUserHandler == nil {
		sendError(w, "ServiceUnavailable", errUserHandlerNotInit, http.StatusServiceUnavailable, nil)
		return
	}
	defaultUserHandler.UnlinkUserSSO(w, r)
}

// UnlinkUserSSO removes the SSO identity that owns an account, so the next SSO
// login with its verified e-mail binds it again (core.UnlinkUserSSO). The step an
// IdP migration that changes subjects needs.
func (h *UserHandler) UnlinkUserSSO(w http.ResponseWriter, r *http.Request) {
	admin, ok := mustGetUser(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseUint(chi.URLParam(r, "id"), 10, 32)
	if err != nil {
		sendError(w, "InvalidParameter", errInvalidUserID, http.StatusBadRequest, nil)
		return
	}
	if err := h.coreService.UnlinkUserSSO(r.Context(), admin.UserID, uint(id)); err != nil {
		if sendAuditUnavailable(w, err) {
			return
		}
		switch {
		case errors.Is(err, core.ErrInsufficientAdminAuthority):
			sendError(w, "PermissionDenied", clientSafe(err), http.StatusForbidden, nil)
		case errors.Is(err, storage.ErrUserNotFound):
			sendError(w, "NotFound", errUserNotFound, http.StatusNotFound, nil)
		case errors.Is(err, core.ErrNoSSOIdentity):
			sendError(w, "Conflict", core.ErrNoSSOIdentity.Error(), http.StatusConflict, nil)
		case errors.Is(err, core.ErrValidation):
			sendError(w, "ValidationError", err.Error(), http.StatusBadRequest, nil)
		default:
			log.Printf("SSO unlink error for user %d: %v", uint(id), err)
			sendError(w, "InternalError", "Failed to unlink the SSO identity", http.StatusInternalServerError, nil)
		}
		return
	}
	sendSuccess(w, nil, "SSO identity unlinked")
}
