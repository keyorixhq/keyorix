package core

import (
	"cmp"
	"context"
	"fmt"
	"slices"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// ScopedRoleGrant is one DIRECT role grant of a user together with the scope it
// applies at (0 = global, same convention as SetUserRoles' scope).
type ScopedRoleGrant struct {
	Role          *models.Role
	ProjectID     uint
	EnvironmentID uint
}

// GetUserRoleGrantsByID is GetUserRolesByID with the scope of each grant: one entry
// per (role, project, environment), so a role held both globally and in a project
// comes back twice. It lists the same grants as GetUserRolesByID (direct, not
// expired; a group-inherited role is not a direct grant), ordered global first, then
// by project, environment and role ID. A grant removed between the reads below is
// left out rather than failing the call.
func (c *KeyorixCore) GetUserRoleGrantsByID(ctx context.Context, userID uint) ([]ScopedRoleGrant, error) {
	roles, err := c.GetUserRolesByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	byID := make(map[uint]*models.Role, len(roles))
	for _, r := range roles {
		byID[r.ID] = r
	}

	scopes, err := c.storage.GetUserRoleScopes(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", i18n.T("ErrorRetrievalFailed", nil), err)
	}
	slices.SortFunc(scopes, func(a, b storage.Scope) int {
		return cmp.Or(cmp.Compare(a.ProjectID, b.ProjectID), cmp.Compare(a.EnvironmentID, b.EnvironmentID))
	})

	grants := make([]ScopedRoleGrant, 0, len(roles))
	for _, scope := range scopes {
		ids, err := c.storage.GetUserRoleIDsExact(ctx, userID, scope)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", i18n.T("ErrorRetrievalFailed", nil), err)
		}
		slices.Sort(ids)
		for _, id := range ids {
			if role, ok := byID[id]; ok {
				grants = append(grants, ScopedRoleGrant{Role: role, ProjectID: scope.ProjectID, EnvironmentID: scope.EnvironmentID})
			}
		}
	}
	return grants, nil
}
