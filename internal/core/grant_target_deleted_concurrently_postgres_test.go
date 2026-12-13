// grant_target_deleted_concurrently_postgres_test.go — NOV-3 P03: a direct role
// grant whose target user is deleted after the grant's existence check
// (requireGrantTargetExists) but before its transaction writes nothing.
//
// The check reads the user outside the grant's transaction. DeleteUser locks
// the user row and soft-deletes it in its own transaction. Without the
// in-transaction check, the grant's separation-of-duties fence waits on that
// row, finds it gone once the delete commits, skips it (lockUserRowsOn), and
// the grant commits with its role.assigned row for a deleted user.
//
// The interleaving is forced: a third connection soft-deletes the user and
// holds the row lock uncommitted, so the grant's early check still sees the
// user and its transaction stalls on the row; then the delete commits.
//
// PostgreSQL only: SQLite serializes write transactions, so the delete cannot
// commit inside the window.
package core

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/identity"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

func TestDirectRoleGrant_TargetDeletedAfterCheck_WritesNothing_Postgres(t *testing.T) {
	t.Parallel()
	f := newCTAReview(t)

	roleName, err := identity.NewFoldedName("p03-race-role")
	require.NoError(t, err)
	role, err := f.setup.Storage().CreateRole(f.ctx, roleName, "granted while its target is deleted")
	require.NoError(t, err)
	require.NoError(t, f.setup.Storage().SetRoleAssignableScope(f.ctx, role.ID, models.RoleAssignableAny))

	cases := []struct {
		name   string
		assign func(ctx context.Context, userID uint) error
	}{
		{"AssignUserRole", func(ctx context.Context, userID uint) error {
			return f.coreA.AssignUserRole(ctx, f.adminID, userID, role.ID, Scope{}, false)
		}},
		{"AssignUserRoleWithExpiry", func(ctx context.Context, userID uint) error {
			return f.coreA.AssignUserRoleWithExpiry(ctx, f.adminID, userID, role.ID, Scope{}, time.Now().Add(time.Hour), false)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			target, err := f.setup.CreateUser(f.ctx, &CreateUserRequest{
				Username: "p03-race-" + tc.name, Email: "p03-race-" + tc.name + "@example.com", Password: "Qr7#Kp2$Lm5@Vn9!",
			})
			require.NoError(t, err)

			holder := f.setupDB.Begin()
			require.NoError(t, holder.Error)
			defer holder.Rollback()
			require.NoError(t, holder.Exec("SELECT id FROM users WHERE id = ? FOR UPDATE", target.ID).Error)
			require.NoError(t, holder.Exec("UPDATE users SET deleted_at = now() WHERE id = ?", target.ID).Error)
			var holderPID int64
			require.NoError(t, holder.Raw("SELECT pg_backend_pid()").Scan(&holderPID).Error)

			assignedBefore := f.countLive(&models.AuditEvent{}, "event_type = ?", EventRoleAssigned)
			ctx, cancel := context.WithTimeout(f.ctx, 60*time.Second)
			defer cancel()
			var wg sync.WaitGroup
			var grantErr error
			wg.Go(func() { grantErr = tc.assign(ctx, target.ID) })
			// Barrier: the grant passed its early check and waits on the user's row.
			require.Eventually(t, func() bool {
				var pids []int64
				require.NoError(t, f.setupDB.Raw("SELECT pid FROM pg_stat_activity WHERE ? = ANY(pg_blocking_pids(pid))", holderPID).Scan(&pids).Error)
				return len(pids) > 0
			}, 30*time.Second, 5*time.Millisecond, "the grant never blocked on the target's row lock")
			require.NoError(t, holder.Commit().Error)
			wg.Wait()

			require.ErrorIs(t, grantErr, storage.ErrUserNotFound, "a grant to a user deleted before it committed is refused as user-not-found")
			var grants int64
			require.NoError(t, f.setupDB.Unscoped().Model(&models.UserRole{}).Where("user_id = ? AND role_id = ?", target.ID, role.ID).Count(&grants).Error)
			require.Zero(t, grants, "no grant row for the deleted user")
			require.Equal(t, assignedBefore, f.countLive(&models.AuditEvent{}, "event_type = ?", EventRoleAssigned),
				"no role.assigned row for the deleted user")
		})
	}
}
