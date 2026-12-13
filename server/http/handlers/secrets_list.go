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
// Decision tree:
//  1. If a specific project_id or environment_id filter is in the query, call
//     ListSecretsWithSharingInfo directly — it returns owned + ACL-granted
//     secrets within the requested scope. Users with no project role but
//     per-secret ACL grants see exactly their granted secrets; users with
//     neither see an empty list. No 403 is returned for scoped queries.
//  2. If no scope filter is given, check for a global (Scope{}) grant first.
//     Global readers proceed normally (original behaviour).
//  3. If neither check passes, enumerate every scope where the user holds
//     secrets.read, fetch secrets for each, union them (deduplicated by ID),
//     and return the merged page. A user with NO role scopes calls
//     ListSecretsWithSharingInfo without a scope filter so that their owned
//     and ACL-granted secrets are still surfaced.
//  4. Machine principals skip steps 2–3 and always use ListSecretsInScope
//     (machines have no user ownership model and are already gated by their
//     own role assignments).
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
		h.resolveSecretNames(r.Context(), response.Secrets)
		h.sendSuccess(w, newSecretListResponseWire(response), "")
		return
	}

	// Human principal path — authorization is performed here (the route has no
	// RequireScopedPermission middleware for this endpoint).
	requestedScope := core.Scope{}
	if filter.ProjectID != nil {
		requestedScope.ProjectID = *filter.ProjectID
	}
	if filter.EnvironmentID != nil {
		requestedScope.EnvironmentID = *filter.EnvironmentID
	}

	scopeRequested := requestedScope.ProjectID != 0 || requestedScope.EnvironmentID != 0

	if scopeRequested {
		// Scoped listing. Two visibility tiers, no hard 403 in either case (a
		// blanket 403 here would block an ACL-only principal who holds a
		// valid per-secret grant in the requested scope but no project role):
		//
		//  - Role-authorized for this exact scope: surface every secret the
		//    ROLE grants visibility to, not just what this user personally
		//    owns or holds an ACL/share grant for. Matches what per-secret
		//    GET endpoints already grant via RequireScopedPermission --
		//    without this, a project-scoped viewer role could read any
		//    individual secret in their project but never discover it via
		//    listing.
		//  - Otherwise: owned secrets + ACL-granted secrets only (unchanged
		//    prior behavior), so ACL-only users still see their grants and
		//    users with no access at all see an empty list.
		scopeOK, aerr := h.coreService.AuthorizePrincipal(
			r.Context(), userCtx.ActorKind(), userCtx.PrincipalID(), permSecretsRead, requestedScope,
		)
		if aerr == nil && scopeOK {
			response, err = h.coreService.ListSecretsInScopeWithSharingInfo(r.Context(), userCtx.UserID, filter)
		} else {
			response, err = h.coreService.ListSecretsWithSharingInfo(r.Context(), userCtx.UserID, filter)
		}
		if err != nil {
			h.sendListSecretsError(w, err)
			return
		}
		h.resolveSecretNames(r.Context(), response.Secrets)
		h.sendSuccess(w, newSecretListResponseWire(response), "")
		return
	}

	// No scope filter — steps 2 and 3 of the tree above. That logic now lives in
	// core.ListReadableSecrets (internal/core/secret_readable_listing.go), unchanged
	// in behaviour except for two defects it fixes on the way (see that function).
	//
	// #2780 is why it moved: the dashboard's TOTAL SECRETS tile is supposed to be
	// the count OF this list, and it was computing a different thing entirely
	// (secrets the caller had authored), so a project member who had created nothing
	// was told they had zero while reading five. Two places deriving "what can this
	// caller read" independently is exactly how #2781's two-definitions bug
	// happened; there is now one function, and the dashboard's number is its Total.
	response, err = h.coreService.ListReadableSecrets(r.Context(), userCtx.UserID, userCtx.PrincipalID(), filter)
	if err != nil {
		h.sendListSecretsError(w, err)
		return
	}
	h.resolveSecretNames(r.Context(), response.Secrets)
	h.sendSuccess(w, newSecretListResponseWire(response), "")
}

// sendListSecretsError answers a failed human-principal secrets list. A share list at
// the storage row cap is refused by core (ErrShareListOverCap) rather than shortened;
// it is a typed 422 with the same body shape as GET /shares (shares_query.go), not a
// 500, so a user with more shares than the cap can tell the cause from an outage.
// Logged first either way, so an operator can see a user stuck at the cap. The 422
// body is the sentinel's own fixed text, never err.Error(): a wrap added anywhere in
// the chain must not reach the response.
func (h *SecretHandler) sendListSecretsError(w http.ResponseWriter, err error) {
	log.Printf("Error listing secrets: %v", err)
	if errors.Is(err, core.ErrShareListOverCap) {
		h.sendError(w, "ShareListOverCap", core.ErrShareListOverCap.Error(), http.StatusUnprocessableEntity, nil)
		return
	}
	h.sendError(w, "InternalError", errFailedToListSecrets, http.StatusInternalServerError, nil)
}
