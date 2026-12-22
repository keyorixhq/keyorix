// secrets_tags.go — GetTags / SetTags handlers: free-form tags on a secret.
package handlers

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/server/errclass"
	"github.com/keyorixhq/keyorix/server/middleware"
)

// GetTags handles GET /api/v1/secrets/{id}/tags — the secret's tags. Scoped
// secrets.read is enforced by the router; core re-checks read access.
func (h *SecretHandler) GetTags(w http.ResponseWriter, r *http.Request) {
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
	ctx, faults := core.WithAuthorizeFaultRecorder(r.Context())
	tags, err := h.coreService.GetSecretTags(ctx, uint(id), userCtx.UserID)
	if err != nil {
		h.tagError(w, r, faults, err, "Failed to list tags")
		return
	}
	if tags == nil {
		tags = []string{}
	}
	h.sendSuccess(w, map[string]any{"tags": tags}, "")
}

// SetTags handles PUT /api/v1/secrets/{id}/tags with {"tags":[...]} — replaces the
// secret's tag set. Scoped secrets.write is enforced by the router; core re-checks
// write access and normalizes the tags. Returns the stored set.
func (h *SecretHandler) SetTags(w http.ResponseWriter, r *http.Request) {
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
	var body struct {
		Tags *[]string `json:"tags"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		h.sendError(w, "BadRequest", "Invalid request body", http.StatusBadRequest, nil)
		return
	}
	// The spec requires tags and declares it non-nullable. An absent or null member
	// used to read as an empty list and wiped the existing tags (#5791); an explicit
	// [] still clears them.
	if body.Tags == nil {
		h.sendError(w, "BadRequest", "tags is required and must not be null", http.StatusBadRequest, nil)
		return
	}
	// The recorder tells a permission refusal core reached through a storage outage of
	// the permission lookup from a verdict (#3873).
	ctx, faults := core.WithAuthorizeFaultRecorder(r.Context())
	tags, err := h.coreService.SetSecretTags(ctx, uint(id), userCtx.UserID, *body.Tags)
	if err != nil {
		h.tagError(w, r, faults, err, "Failed to set tags")
		return
	}
	if tags == nil {
		tags = []string{}
	}
	h.sendSuccess(w, map[string]any{"tags": tags}, "")
}

// tagError maps a core error to the right status for the tag endpoints through the
// shared classifier; faults is the permission-lookup fault recorder (#3873).
func (h *SecretHandler) tagError(w http.ResponseWriter, r *http.Request, faults *core.AuthorizeFaultRecorder, err error, fallback string) {
	answerCoreError(w, r, err, coreErrorAnswer{op: "changing secret tags", faults: faults, texts: coreErrorTexts{
		errclass.NotFound:         "Secret not found",
		errclass.PermissionDenied: "Not authorized for this secret",
		errclass.Internal:         fallback,
	}})
}
