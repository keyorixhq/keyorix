// list_project_mfa.go — the per-project MFA policy (ADR-037) on lists whose rows can
// come from more than one project.
package handlers

import (
	"net/http"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/server/middleware"
)

// refuseRowsProjectMFA applies the per-project MFA policy (ADR-037) over the projects
// of a list's rows before the list is written. When any row belongs to a project that
// requires a second factor the session lacks, the whole response is refused (403
// ProjectMFARequired; 503 when the policy cannot be read) and true is returned.
//
// A list that is not pinned to one project gets no help from the route gate: a
// RequirePermission or unscoped RequireScopedPermission gate checks MFA at project 0,
// which is a no-op. Without this, the list returns the rows the single-row read of
// the same project refuses (#G17, MFA-LIST-REST-1). The gRPC ListSecrets refuses the
// same way (enforceProjectMFAForProjects), not by dropping rows.
func refuseRowsProjectMFA[T any](w http.ResponseWriter, r *http.Request, cs *core.KeyorixCore, rows []T, projectOf func(T) uint) bool {
	projectIDs := make([]uint, 0, len(rows))
	for _, row := range rows {
		projectIDs = append(projectIDs, projectOf(row))
	}
	return middleware.RefuseProjectsMFA(w, r, cs, projectIDs)
}
