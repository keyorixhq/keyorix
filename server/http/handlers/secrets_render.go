// secrets_render.go — RenderTemplate handler: expand ${secret:env/name} references
// in a template using the caller's read access, scoped to one project.
package handlers

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/server/middleware"
)

// RenderTemplate handles POST /api/v1/projects/{id}/secrets/render — body
// {"template": "...${secret:production/db-password}..."} → {"rendered": "..."}.
// Read-only: it resolves references within the project the caller can read, per the
// per-secret permission check.
func (h *SecretHandler) RenderTemplate(w http.ResponseWriter, r *http.Request) {
	userCtx := middleware.GetUserFromContext(r.Context())
	if userCtx == nil {
		h.sendError(w, "Unauthorized", "User context not found", http.StatusUnauthorized, nil)
		return
	}
	id, err := strconv.ParseUint(chi.URLParam(r, "id"), 10, 32)
	if err != nil {
		h.sendError(w, "BadRequest", "Invalid project ID", http.StatusBadRequest, nil)
		return
	}
	var reqBody struct {
		Template string `json:"template"`
	}
	if err := json.NewDecoder(r.Body).Decode(&reqBody); err != nil {
		h.sendError(w, "InvalidJSON", "Invalid JSON in request body", http.StatusBadRequest, nil)
		return
	}

	rendered, err := h.coreService.RenderSecretTemplate(r.Context(), reqBody.Template, uint(id), userCtx.UserID, userCtx.Username, clientIP(r), r.Header.Get("User-Agent"))
	if err != nil {
		h.sendRenderTemplateError(w, r, userCtx, err)
		return
	}

	h.sendSuccess(w, map[string]any{"rendered": rendered}, "")
}

// sendRenderTemplateError dispatches the correct HTTP error for a RenderSecretTemplate
// failure. Extracted from RenderTemplate to reduce its cognitive complexity.
func (h *SecretHandler) sendRenderTemplateError(w http.ResponseWriter, r *http.Request, userCtx *middleware.UserContext, err error) {
	// A referenced secret's secret.read row could not be written (G10): nothing was
	// rendered, answered as an audit outage (503 audit_unavailable), not a 500.
	if sendAuditUnavailable(w, err) {
		return
	}
	// A referenced secret's own state refused the read (ERRMAP-1). Core raises
	// these only after the per-reference permission check passed (stageRenderRef),
	// so naming the refusal reveals nothing to a caller who cannot read it.
	if h.sendSecretReadRefusal(w, err) {
		return
	}
	// A storage read fault says nothing about the referenced secret: retry, not 404.
	if sendStorageUnavailable(w, err) {
		return
	}
	switch {
	// core.ErrSecretRefNotFound covers both "no such secret" and "exists but no
	// read access" — must be checked before the generic "not found" / "permission"
	// substring branches. ADR-096: RequireScopedPermission on this route already
	// gates access to the PROJECT, but a template can reference secrets by name
	// anywhere within it, so this is a second, per-reference existence check that
	// needs the same 403-for-both treatment — only a caller who holds
	// secrets.read at GLOBAL scope may learn "no such secret" from "exists, you
	// can't read it"; everyone else gets the identical denial as a real
	// permission failure (same branch, same body, by construction below).
	case errors.Is(err, core.ErrSecretRefNotFound):
		// The global-scope probe is an authorize lookup: if IT hits a storage outage
		// the answer is 503, not the 403 that would pass for "you hold nothing"
		// (INV-MW-authorize-lookup-error-is-503).
		held, aerr := middleware.AuthorizedAtGlobalScope(r.Context(), h.coreService, userCtx, permSecretsRead)
		if aerr == nil && held {
			// The holder may learn existence anyway, so a per-reference permission
			// check that could not be evaluated is answered as what it is (retry),
			// not as "no such secret". Everyone else keeps the identical refusal
			// below: that fault only happens for a secret that exists.
			if sendStorageUnavailable(w, core.SecretRefCheckFault(err)) {
				return
			}
			h.sendError(w, "NotFound", "Secret not found", http.StatusNotFound, nil)
			return
		}
		refuseUnlessAuthorized(w, r, held, aerr, func() {
			h.sendError(w, "Forbidden", "Not authorized to read a referenced secret", http.StatusForbidden, nil)
		})
	case isSecretNotFound(err):
		h.sendError(w, "NotFound", err.Error(), http.StatusNotFound, nil)
	case isPermissionRefusal(err):
		h.sendError(w, "Forbidden", "Not authorized to read a referenced secret", http.StatusForbidden, nil)
	case errors.Is(err, core.ErrSecretInvalidInput):
		h.sendError(w, "ValidationError", err.Error(), http.StatusBadRequest, nil)
	default:
		h.sendError(w, "InternalError", "Failed to render template", http.StatusInternalServerError, nil)
	}
}
