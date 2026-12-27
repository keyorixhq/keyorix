// secrets_usage.go — usage-analytics handlers (most-accessed / unused secrets).
//
// Routes (under /api/v1/secrets):
//
//	GET /usage/most-accessed — top secrets by read count (params: project_id, environment_id, days, limit)
//	GET /usage/unused        — secrets not read in N days, never-read first (params: project_id, environment_id, days)
package handlers

import (
	"log"
	"net/http"
	"strconv"

	"github.com/keyorixhq/keyorix/server/middleware"
)

// parseProjectIDQuery reads an optional project_id query param. Returns
// (nil, true) when absent, (ptr, true) when valid, (nil, false) when malformed.
func parseProjectIDQuery(r *http.Request) (*uint, bool) {
	v := r.URL.Query().Get("project_id")
	if v == "" {
		return nil, true
	}
	id, err := strconv.ParseUint(v, 10, 32)
	if err != nil {
		return nil, false
	}
	uid := uint(id)
	return &uid, true
}

// parseIntQuery reads an optional positive int query param, falling back to def.
func parseIntQuery(r *http.Request, key string, def int) int {
	v := r.URL.Query().Get(key)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return def
	}
	return n
}

// UsageMostAccessed handles GET /api/v1/secrets/usage/most-accessed
func (h *SecretHandler) UsageMostAccessed(w http.ResponseWriter, r *http.Request) {
	if middleware.GetUserFromContext(r.Context()) == nil {
		h.sendError(w, "Unauthorized", "User context not found", http.StatusUnauthorized, nil)
		return
	}

	projectID, ok := parseProjectIDQuery(r)
	if !ok {
		h.sendError(w, "InvalidParameter", "Invalid project_id", http.StatusBadRequest, nil)
		return
	}
	// Honour environment_id so an environment-scoped reader's view is confined to
	// their environment (the route gate authorizes at {project, environment} via
	// ScopeFromQuery, but this previously ignored the env and returned the whole
	// project's aggregate usage data regardless of the caller's actual scope).
	environmentID, perr := parseOptionalUintQuery(r, "environment_id")
	if perr != nil {
		h.sendError(w, "InvalidParameter", errInvalidEnvIDField, http.StatusBadRequest, nil)
		return
	}
	days := parseIntQuery(r, "days", 30)
	limit := parseIntQuery(r, "limit", 10)

	stats, err := h.coreService.MostAccessedSecrets(r.Context(), projectID, environmentID, days, limit)
	if err != nil {
		h.sendError(w, "InternalError", "Failed to compute most-accessed secrets", http.StatusInternalServerError, nil)
		return
	}
	envIDs := make([]uint, 0, len(stats))
	for _, s := range stats {
		envIDs = append(envIDs, s.EnvironmentID)
	}
	if h.refuseUsageRowsMFA(w, r, envIDs) {
		return
	}

	h.sendSuccess(w, map[string]any{"secrets": stats, "days": days}, "")
}

// UsageUnused handles GET /api/v1/secrets/usage/unused
func (h *SecretHandler) UsageUnused(w http.ResponseWriter, r *http.Request) {
	if middleware.GetUserFromContext(r.Context()) == nil {
		h.sendError(w, "Unauthorized", "User context not found", http.StatusUnauthorized, nil)
		return
	}

	projectID, ok := parseProjectIDQuery(r)
	if !ok {
		h.sendError(w, "InvalidParameter", "Invalid project_id", http.StatusBadRequest, nil)
		return
	}
	// Honour environment_id so an environment-scoped reader's view is confined to
	// their environment (see UsageMostAccessed).
	environmentID, perr := parseOptionalUintQuery(r, "environment_id")
	if perr != nil {
		h.sendError(w, "InvalidParameter", errInvalidEnvIDField, http.StatusBadRequest, nil)
		return
	}
	days := parseIntQuery(r, "days", 30)

	stats, err := h.coreService.UnusedSecrets(r.Context(), projectID, environmentID, days)
	if err != nil {
		h.sendError(w, "InternalError", "Failed to compute unused secrets", http.StatusInternalServerError, nil)
		return
	}
	envIDs := make([]uint, 0, len(stats))
	for _, s := range stats {
		envIDs = append(envIDs, s.EnvironmentID)
	}
	if h.refuseUsageRowsMFA(w, r, envIDs) {
		return
	}

	h.sendSuccess(w, map[string]any{"secrets": stats, "days": days}, "")
}

// refuseUsageRowsMFA applies the per-project MFA policy (ADR-037) over the projects of
// a usage report's rows. Without project_id the report spans every project behind a
// project-0 gate (#G17). Its rows name only their environment, so the environments are
// mapped to their projects first. A failed lookup refuses (503), it never lets the
// report through. An environment that no longer exists maps to no project, as a
// nonexistent project is no MFA question (middleware.ProjectMFAVerdict).
func (h *SecretHandler) refuseUsageRowsMFA(w http.ResponseWriter, r *http.Request, envIDs []uint) bool {
	if len(envIDs) == 0 {
		return false
	}
	envs, err := h.coreService.ListEnvironments(r.Context())
	if err != nil {
		log.Printf("usage report: failed to resolve environments for the MFA check: %v", err)
		middleware.WriteProjectMFARefusal(w, err)
		return true
	}
	projectOfEnv := make(map[uint]uint, len(envs))
	for _, e := range envs {
		if e != nil {
			projectOfEnv[e.ID] = e.ProjectID
		}
	}
	return refuseRowsProjectMFA(w, r, h.coreService, envIDs, func(id uint) uint { return projectOfEnv[id] })
}
