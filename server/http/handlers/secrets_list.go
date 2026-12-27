// secrets_list.go — ListSecrets handler.
//
// Handles GET /api/v1/secrets with filtering, pagination, and sharing info.
// For CRUD operations see secrets_crud.go.
package handlers

import (
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/server/middleware"
)

// ListSecrets handles GET /api/v1/secrets.
//
// Authorization is performed inside this handler (the route carries NO
// RequireScopedPermission middleware for this endpoint) so that project-scoped
// readers — who lack a global secrets.read grant — get the union of all secrets
// they can read across their accessible project/environment scopes rather than
// a blanket 403.
//
// Decision tree (human callers: core.ListReadableSecrets, which also serves the
// gRPC ListSecrets and the dashboard count):
//  1. Global secrets.read: every secret (in the requested scope, if one is given).
//  2. Role-granted read scopes: their union (narrowed to the requested scope); a
//     scoped request also lists the caller's own owned/shared/ACL rows in it.
//  3. No role scope: the owned ∪ shared (direct and group) ∪ ACL-granted set, in the
//     requested scope if one is given. Never a 403: no grant, empty list.
//  4. Machine principals must name project_id, are authorized at that scope and use
//     ListSecretsInScope (ADR-030: no ownership model).
//
// include_deleted is refused: deleted secrets are listed only by the recycle bin
// (#5286).
func (h *SecretHandler) ListSecrets(w http.ResponseWriter, r *http.Request) { // NOSONAR -- cognitive complexity 41, suppress go:S3776
	userCtx := middleware.GetUserFromContext(r.Context())
	if userCtx == nil {
		h.sendError(w, "Unauthorized", "User context not found", http.StatusUnauthorized, nil)
		return
	}

	// `environment` (a bare name) has never been a recognized filter here — only
	// the numeric `environment_id` below is honored — but it was silently
	// ignored rather than rejected, so a caller could believe a listing was
	// scoped by environment name when it was actually unscoped (#2012 inventory,
	// finding S2: this let `secret render`/`secret rotate` in the CLI resolve a
	// same-named secret from the wrong project/environment). Reject it loudly so
	// no other caller can make the same mistake.
	if r.URL.Query().Get("environment") != "" {
		h.sendError(w, "BadRequest", "unsupported filter 'environment' (by name) — use environment_id (numeric), together with project_id", http.StatusBadRequest, nil)
		return
	}

	// Soft-deleted secrets are listed only by the project recycle bin, which has its
	// own route gate (#5286). include_deleted used to put them on this list under the
	// live-row read decision; refuse it rather than ignore it, so no caller believes it
	// got the deleted rows.
	if v := r.URL.Query().Get("include_deleted"); v != "" && v != "false" {
		h.sendError(w, "BadRequest", "unsupported filter 'include_deleted' — list deleted secrets with GET /api/v1/projects/{id}/secrets/deleted", http.StatusBadRequest, nil)
		return
	}

	page := 1
	pageSize := 20

	if pageStr := r.URL.Query().Get("page"); pageStr != "" {
		if p, err := strconv.Atoi(pageStr); err == nil && p > 0 {
			// Clamp the page so a very large value can't force a huge OFFSET scan over the
			// whole table on every request (deep-pagination DoS).
			if p > maxListPage {
				p = maxListPage
			}
			page = p
		}
	}
	if pageSizeStr := r.URL.Query().Get("page_size"); pageSizeStr != "" {
		if ps, err := strconv.Atoi(pageSizeStr); err == nil && ps > 0 && ps <= 100 {
			pageSize = ps
		}
	}
	if pageSizeStr := r.URL.Query().Get("pageSize"); pageSizeStr != "" {
		if ps, err := strconv.Atoi(pageSizeStr); err == nil && ps > 0 && ps <= 100 {
			pageSize = ps
		}
	}

	filter := &models.SecretListFilter{
		Page:      page,
		PageSize:  pageSize,
		SortBy:    r.URL.Query().Get("sort_by"),
		SortOrder: r.URL.Query().Get("sort_order"),
	}

	if search := strings.TrimSpace(r.URL.Query().Get("search")); search != "" {
		filter.Search = &search
	}

	if r.URL.Query().Get("show_owned_only") == "true" {
		filter.ShowOwnedOnly = true
	}
	if r.URL.Query().Get("show_shared_only") == "true" {
		filter.ShowSharedOnly = true
	}
	if permission := r.URL.Query().Get("permission"); permission != "" {
		filter.Permission = permission
	}
	if typeParam := strings.TrimSpace(r.URL.Query().Get("type")); typeParam != "" {
		filter.Type = &typeParam
	}
	if cls := strings.TrimSpace(r.URL.Query().Get("classification")); cls != "" {
		// Data-classification filter (ISO A.5.12); "unclassified" matches secrets
		// with no label (handled in the storage layer).
		filter.Classification = &cls
	}
	// Tag filter: repeatable ?tag=a&tag=b or a single comma-separated ?tag=a,b.
	// A secret must carry every requested tag (AND).
	for _, raw := range r.URL.Query()["tag"] {
		for part := range strings.SplitSeq(raw, ",") {
			if t := strings.TrimSpace(part); t != "" {
				filter.Tags = append(filter.Tags, t)
			}
		}
	}
	if projectStr := r.URL.Query().Get("project_id"); projectStr != "" {
		if pID, err := strconv.ParseUint(projectStr, 10, 32); err == nil {
			pIDUint := uint(pID)
			filter.ProjectID = &pIDUint
		}
	}
	if envStr := r.URL.Query().Get("environment_id"); envStr != "" {
		if eID, err := strconv.ParseUint(envStr, 10, 32); err == nil {
			eIDUint := uint(eID)
			filter.EnvironmentID = &eIDUint
		}
	}
	if eb := r.URL.Query().Get("expires_before"); eb != "" {
		if t, err := time.Parse(time.RFC3339, eb); err == nil {
			filter.ExpiresBefore = &t
		}
	}
	if pidStr := r.URL.Query().Get("parent_id"); pidStr != "" {
		if pID, err := strconv.ParseUint(pidStr, 10, 32); err == nil {
			pIDUint := uint(pID)
			filter.ParentID = &pIDUint
		}
	}
	if r.URL.Query().Get("folder_only") == "true" {
		filter.FolderOnly = true
	}

	// Machine principals (ADR-030) have no user identity for the owned/shared
	// model; they list by their authorized scope without the scoped-union logic.
	// Security gate (CWE-862): a machine token must supply an explicit project_id
	// and must be authorized for secrets.read within that project. Without this
	// gate, any machine token (regardless of its assigned project scope) could
	// enumerate secrets from arbitrary projects or across all projects.
	var response *models.SecretListResponse
	var err error
	if userCtx.MachineIdentityID != nil {
		if filter.ProjectID == nil {
			h.sendError(w, "BadRequest", "machine tokens must specify project_id", http.StatusBadRequest, nil)
			return
		}
		scope := core.Scope{ProjectID: *filter.ProjectID}
		if filter.EnvironmentID != nil {
			scope.EnvironmentID = *filter.EnvironmentID
		}
		allowed, aerr := h.coreService.AuthorizePrincipal(
			r.Context(), userCtx.ActorKind(), userCtx.PrincipalID(), permSecretsRead, scope,
		)
		if refuseUnlessAuthorized(w, r, allowed, aerr, func() {
			h.sendError(w, "Forbidden", "Insufficient permissions", http.StatusForbidden, nil)
		}) {
			return
		}
		// A machine owns no secrets and has none shared with it (ADR-030), and
		// ListSecretsInScope deliberately applies neither ownership filter. Ignoring
		// them would return everything in scope for a request that asked for a
		// subset, so fail closed to the empty set instead.
		if filter.ShowOwnedOnly || filter.ShowSharedOnly {
			page, pageSize := filter.Page, filter.PageSize
			if page < 1 {
				page = 1
			}
			if pageSize < 1 {
				pageSize = 20
			}
			h.sendSuccess(w, newSecretListResponseWire(&models.SecretListResponse{
				Secrets: nil, Page: page, PageSize: pageSize, TotalPages: 1,
			}), "")
			return
		}
		response, err = h.coreService.ListSecretsInScope(r.Context(), filter)
		if err != nil {
			log.Printf("Error listing secrets: %v", err)
			h.sendError(w, "InternalError", errFailedToListSecrets, http.StatusInternalServerError, nil)
			return
		}
		if h.refuseSecretListMFA(w, r, filter, response) {
			return
		}
		h.resolveSecretNames(r.Context(), response.Secrets)
		h.sendSuccess(w, newSecretListResponseWire(response), "")
		return
	}

	// Human principal, scoped or not. core.ListReadableSecrets
	// (internal/core/secret_readable_listing.go) decides both, so the list, the scoped
	// project view and the dashboard's TOTAL SECRETS tile (#2780) share one definition
	// of "what can this caller read". The scoped request used to be decided here, and
	// without shares or a narrower role scope inside the project (#5287); no hard 403
	// either way: a caller with nothing readable in scope gets an empty list.
	response, err = h.coreService.ListReadableSecrets(r.Context(), userCtx.UserID, userCtx.PrincipalID(), filter)
	if err != nil {
		h.sendListSecretsError(w, r, err)
		return
	}
	if h.refuseSecretListMFA(w, r, filter, response) {
		return
	}
	h.resolveSecretNames(r.Context(), response.Secrets)
	h.sendSuccess(w, newSecretListResponseWire(response), "")
}

// refuseSecretListMFA applies the per-project MFA policy (ADR-037) to a secret list, as
// the gRPC ListSecrets does: over the requested project_id and over the project of
// every returned row. The route has no scope gate, and an unscoped list spans every
// project the caller reads, so without this the list returned the rows GET
// /secrets/{id} refuses (MFA-LIST-REST-1). Machine tokens are exempt in the verdict
// itself (ADR-037: non-interactive credentials).
func (h *SecretHandler) refuseSecretListMFA(w http.ResponseWriter, r *http.Request, filter *models.SecretListFilter, response *models.SecretListResponse) bool {
	projectIDs := make([]uint, 0, len(response.Secrets)+1)
	if filter.ProjectID != nil {
		// The named project decides even when it has no rows, as the scope gate of
		// every other project-scoped list does.
		projectIDs = append(projectIDs, *filter.ProjectID)
	}
	for _, s := range response.Secrets {
		if s != nil && s.SecretNode != nil {
			projectIDs = append(projectIDs, s.ProjectID)
		}
	}
	return middleware.RefuseProjectsMFA(w, r, h.coreService, projectIDs)
}

// sendListSecretsError answers a failed human-principal secrets list. A share list at
// the storage row cap is refused by core (ErrShareListOverCap) rather than shortened;
// it is a typed 422 with the same body shape as GET /shares (shares_query.go), not a
// 500, so a user with more shares than the cap can tell the cause from an outage.
// Logged first either way, so an operator can see a user stuck at the cap. The 422
// body is the sentinel's own fixed text, never err.Error(): a wrap added anywhere in
// the chain must not reach the response.
func (h *SecretHandler) sendListSecretsError(w http.ResponseWriter, r *http.Request, err error) {
	log.Printf("Error listing secrets: %v", err)
	if errors.Is(err, core.ErrShareListOverCap) {
		h.sendError(w, "ShareListOverCap", core.ErrShareListOverCap.Error(), http.StatusUnprocessableEntity, nil)
		return
	}
	if core.IsAuthorizeTransient(r.Context(), err) {
		// The listing's authorization lookup failed in an outage: retryable, not a
		// denial and not a shorter list (INV-MW-authorize-lookup-error-is-503).
		w.Header().Set("Retry-After", authorizeLookupUnavailableRetryAfter)
		h.sendError(w, "ServiceUnavailable", authorizeLookupUnavailableMessage, http.StatusServiceUnavailable, nil)
		return
	}
	// A storage read fault the core typed (a folder-grant expansion that could not read
	// its tree) is a retry answer, not a 500: the listing was not produced.
	if sendStorageUnavailable(w, err) {
		return
	}
	h.sendError(w, "InternalError", errFailedToListSecrets, http.StatusInternalServerError, nil)
}
