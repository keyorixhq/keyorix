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

// TestProjectMemberGrants_MissingTargetIsNotFoundAndWritesNothing pins the same
// rule on the other grant paths that reach a missing target (REVIEW-5347 F1, F4):
// SetProjectMemberRole (PUT /projects/{id}/members/{userId}, through
// replaceUserRoleSet like SetUserRoles) and AddProjectMember (POST
// /projects/{id}/members, through addProjectMember). They read the target only in
// the domain check, which reads nothing when no allowlist is configured (the
// default), so before the fix both wrote a role row for a missing or soft-deleted
// user. The ceiling still comes first on both.
func TestProjectMemberGrants_MissingTargetIsNotFoundAndWritesNothing(t *testing.T) {
	t.Parallel()
	const missing = uint(999998)
	grants := map[string]func(c *KeyorixCore, actor, user uint, role string) error{
		"SetProjectMemberRole": func(c *KeyorixCore, actor, user uint, role string) error {
			return c.SetProjectMemberRole(context.Background(), actor, memberOracleProject, user, role, false)
		},
		"AddProjectMember": func(c *KeyorixCore, actor, user uint, role string) error {
			return c.AddProjectMember(context.Background(), actor, memberOracleProject, user, role, false)
		},
	}
	for name, grant := range grants {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newMemberOracleFixture(t)
			f.c.SetMembershipDomainAllowlist(nil) // the default: the domain check reads nothing
			db := f.st.DB()
			role := models.Role{Name: "member-grant-empty", NameFolded: "member-grant-empty", AssignableScope: models.RoleAssignableAny}
			require.NoError(t, db.Create(&role).Error)

			auditRows := func() int64 {
				var n int64
				require.NoError(t, db.Model(&models.AuditEvent{}).Where("event_type = ?", EventRoleAssigned).Count(&n).Error)
				return n
			}
			before := auditRows()

			deleted := ceilingTestUser(t, f, "member-grant-deleted-"+name)
			require.NoError(t, db.Delete(&models.User{}, deleted).Error)

			for _, target := range []uint{missing, deleted} {
				err := grant(f.c, f.actor, target, role.Name)
				assert.ErrorIs(t, err, storage.ErrUserNotFound, "user %d", target)
				assert.NotErrorIs(t, err, ErrPermissionDenied, "user %d", target)
				var rows int64
				require.NoError(t, db.Unscoped().Model(&models.UserRole{}).Where("user_id = ?", target).Count(&rows).Error)
				assert.Zero(t, rows, "no role row was written for user %d", target)
			}
			assert.Equal(t, before, auditRows(), "no role.assigned audit row was written")

			// The ceiling still comes first: refused alike for a missing and an existing user.
			existing := ceilingTestUser(t, f, "member-grant-existing-"+name)
			errMissing := grant(f.c, f.actor, missing, "project_admin")
			errExisting := grant(f.c, f.actor, existing, "project_admin")
			require.ErrorIs(t, errMissing, ErrPermissionDenied)
			require.ErrorIs(t, errExisting, ErrPermissionDenied)
			assert.Equal(t, errExisting.Error(), errMissing.Error(), "the ceiling refusal does not tell a missing user apart")

			// Control: the same request for an existing user succeeds.
			require.NoError(t, grant(f.c, f.actor, existing, role.Name), "premise: the actor may grant the role")
		})
	}
}
