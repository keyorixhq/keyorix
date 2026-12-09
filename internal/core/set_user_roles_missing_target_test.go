package core

import (
	"context"
	"testing"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSetUserRoles_MissingTargetIsNotFoundAndWritesNothing pins OCT-2 P03:
// PUT /users/{id}/roles for a user id that does not exist, or a soft-deleted user,
// answers not-found (storage.ErrUserNotFound, HTTP 404 through errclass) and writes
// no role row and no role.assigned audit row. Before the fix lockUserRowsOn ignored
// the missing user and the requested roles were written for it.
//
// The actor may grant the requested role (the control on an existing user
// succeeds), so the only thing refusing is the missing target. A role the actor
// may not grant is still refused by the ceiling, with the same typed refusal and
// text for a missing user as for an existing one.
func TestSetUserRoles_MissingTargetIsNotFoundAndWritesNothing(t *testing.T) {
	t.Parallel()
	const missing = uint(999999)
	scopes := map[string]Scope{"project": {ProjectID: memberOracleProject}, "global": {}}
	for name, scope := range scopes {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f := newMemberOracleFixture(t)
			db := f.st.DB()
			// No permissions, so within the actor's ceiling; grantable at either scope.
			role := models.Role{Name: "set-roles-empty", NameFolded: "set-roles-empty", AssignableScope: models.RoleAssignableAny}
			require.NoError(t, db.Create(&role).Error)
			other := role.ID

			auditRows := func() int64 {
				var n int64
				require.NoError(t, db.Model(&models.AuditEvent{}).Where("event_type = ?", EventRoleAssigned).Count(&n).Error)
				return n
			}
			before := auditRows()

			// A soft-deleted user is missing too; a role row written for it would be
			// live again after a restore.
			deleted := ceilingTestUser(t, f, "set-roles-deleted-"+name)
			require.NoError(t, db.Delete(&models.User{}, deleted).Error)

			for _, target := range []uint{missing, deleted} {
				for _, want := range [][]uint{nil, {other}} { // the empty set first: it would remove what {other} wrote
					err := f.c.SetUserRoles(ctx, f.actor, target, want, scope, false)
					assert.ErrorIs(t, err, storage.ErrUserNotFound, "user %d, roles %v", target, want)
					assert.NotErrorIs(t, err, ErrPermissionDenied, "user %d, roles %v", target, want)
				}
				var rows int64
				require.NoError(t, db.Unscoped().Model(&models.UserRole{}).Where("user_id = ?", target).Count(&rows).Error)
				assert.Zero(t, rows, "no role row was written for user %d", target)
			}
			assert.Equal(t, before, auditRows(), "no role.assigned audit row was written")

			// The ceiling still comes first: a role the actor may not grant is
			// refused alike for a missing and an existing target.
			admin, err := f.st.GetRoleByName(ctx, "project_admin")
			require.NoError(t, err)
			existing := ceilingTestUser(t, f, "set-roles-existing-"+name)
			errMissing := f.c.SetUserRoles(ctx, f.actor, missing, []uint{admin.ID}, scope, false)
			errExisting := f.c.SetUserRoles(ctx, f.actor, existing, []uint{admin.ID}, scope, false)
			require.ErrorIs(t, errMissing, ErrPermissionDenied)
			require.ErrorIs(t, errExisting, ErrPermissionDenied)
			assert.Equal(t, errExisting.Error(), errMissing.Error(), "the ceiling refusal does not tell a missing user apart")

			// Control: the same request for an existing user succeeds.
			require.NoError(t, f.c.SetUserRoles(ctx, f.actor, existing, []uint{other}, scope, false),
				"premise: the actor may grant the role")
		})
	}
}
