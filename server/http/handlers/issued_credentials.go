package handlers

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/server/middleware"
)

// The offboarding view (INFOSEC-LEASE-HOLDER-1): the live leases and machine
// tokens a principal issued, for the administrator who suspends, deletes or
// removes it from a project. Read-only: each item names the existing route that
// revokes it, which keeps its own authority check and audit row. Core filters
// every item by the caller's own read permission at the item's scope.

// ListUserIssuedCredentials handles GET /api/v1/users/{id}/issued-credentials
// (optional ?project_id= narrows to one project).
func (h *CatalogHandler) ListUserIssuedCredentials(w http.ResponseWriter, r *http.Request) {
	userID, err := strconv.ParseUint(chi.URLParam(r, "id"), 10, 32)
	if err != nil || userID == 0 {
		sendError(w, "InvalidParameter", "Invalid user ID", http.StatusBadRequest, nil)
		return
	}
	var projectID uint64
	if q := r.URL.Query().Get("project_id"); q != "" {
		if projectID, err = strconv.ParseUint(q, 10, 32); err != nil || projectID == 0 {
			sendError(w, "InvalidParameter", errInvalidProjectID, http.StatusBadRequest, nil)
			return
		}
	}
	h.sendIssuedCredentials(w, r, core.IssuerPrincipal{UserID: uint(userID)}, uint(projectID))
}

// ListProjectMemberIssuedCredentials handles
// GET /api/v1/projects/{id}/members/{userId}/issued-credentials: the user's
// issued credentials in this project only (the member-removal view).
func (h *CatalogHandler) ListProjectMemberIssuedCredentials(w http.ResponseWriter, r *http.Request) {
	projectID, ok := mustParseProjectID(w, r)
	if !ok {
		return
	}
	userID, err := strconv.ParseUint(chi.URLParam(r, "userId"), 10, 32)
	if err != nil || userID == 0 {
		sendError(w, "InvalidParameter", "Invalid user ID", http.StatusBadRequest, nil)
		return
	}
	h.sendIssuedCredentials(w, r, core.IssuerPrincipal{UserID: uint(userID)}, projectID)
}

// ListMachineIssuedCredentials handles
// GET /api/v1/projects/{id}/machine-identities/{machineId}/issued-credentials:
// the live leases the machine identity issued.
func (h *CatalogHandler) ListMachineIssuedCredentials(w http.ResponseWriter, r *http.Request) {
	projectID, ok := mustParseProjectID(w, r)
	if !ok {
		return
	}
	machineID, err := strconv.ParseUint(chi.URLParam(r, "machineId"), 10, 32)
	if err != nil || machineID == 0 {
		sendError(w, "InvalidParameter", errInvalidMachineID, http.StatusBadRequest, nil)
		return
	}
	h.sendIssuedCredentials(w, r, core.IssuerPrincipal{MachineIdentityID: uint(machineID)}, projectID)
}

func (h *CatalogHandler) sendIssuedCredentials(w http.ResponseWriter, r *http.Request, issuer core.IssuerPrincipal, projectID uint) {
	userCtx := middleware.GetUserFromContext(r.Context())
	if userCtx == nil {
		sendError(w, "Unauthorized", errUserContext, http.StatusUnauthorized, nil)
		return
	}
	view, err := h.coreService.ListIssuedCredentials(r.Context(), userCtx.ActorKind(), userCtx.PrincipalID(), issuer, projectID)
	if err != nil {
		// #6187: a principal over the cap is a typed 422 with the sentinel's fixed text (never
		// err.Error()), like ShareListOverCap on GET /shares, not a 500. Logged first so an
		// operator can see which principal is stuck at the cap.
		if errors.Is(err, core.ErrIssuedCredentialsOverCap) {
			log.Printf("Error listing issued credentials (user %d, machine %d, project %d): %v", issuer.UserID, issuer.MachineIdentityID, projectID, err)
			sendError(w, "IssuedCredentialsOverCap", core.ErrIssuedCredentialsOverCap.Error(), http.StatusUnprocessableEntity, nil)
			return
		}
		if sendStorageUnavailable(w, err) || sendMachineRefusal(w, err) {
			return
		}
		log.Printf("Error listing issued credentials (user %d, machine %d, project %d): %v", issuer.UserID, issuer.MachineIdentityID, projectID, err)
		sendError(w, "Error", clientSafe(err), http.StatusInternalServerError, nil)
		return
	}
	leases := make([]map[string]any, 0, len(view.Leases))
	for _, l := range view.Leases {
		leases = append(leases, map[string]any{
			"lease_id":       l.LeaseID,
			"config_id":      l.ConfigID,
			"project_id":     l.ProjectID,
			"environment_id": l.EnvironmentID,
			"role_name":      l.RoleName,
			"status":         l.Status,
			"issued_at":      l.IssuedAt,
			"expires_at":     l.ExpiresAt,
			"revoke_path":    fmt.Sprintf("/api/v1/dynamic-secrets/leases/%s/revoke", l.LeaseID),
		})
	}
	tokens := make([]map[string]any, 0, len(view.MachineTokens))
	for _, t := range view.MachineTokens {
		tokens = append(tokens, map[string]any{
			"id":                  t.CredentialID,
			"machine_identity_id": t.MachineIdentityID,
			"project_id":          t.ProjectID,
			"name":                t.Name,
			"prefix":              t.TokenPrefix,
			"created_at":          t.CreatedAt,
			"expires_at":          t.ExpiresAt,
			"revoke_path":         fmt.Sprintf("/api/v1/projects/%d/machine-identities/%d/tokens/%d", t.ProjectID, t.MachineIdentityID, t.CredentialID),
		})
	}
	sendSuccess(w, map[string]any{"leases": leases, "machine_tokens": tokens}, "")
}
