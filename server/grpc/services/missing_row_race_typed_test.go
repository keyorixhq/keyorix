package services

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/keyorixhq/keyorix/internal/core"
	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/core/storage/storagetest"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/testhelper"
	pb "github.com/keyorixhq/keyorix/server/proto/pb"
)

// CORE-ERRORS-TAILS-1 item 1 (#5312) over gRPC: a role or user deleted between core's
// read and its write reached storage's RowsAffected == 0 branch, which answered an
// untyped error and so codes.Internal. The branch now wraps the typed not-found sentinel,
// so the loser answers codes.NotFound like a sequential request for the missing id. The
// row is removed right after the service's own read, the order a concurrent DELETE
// commits in.

func TestDeleteRole_RoleDeletedConcurrentlyAnswersNotFound(t *testing.T) {
	t.Parallel()
	h := testhelper.NewRBACTestHelper(t)
	t.Cleanup(h.Cleanup)
	h.CreateTestUser(t, "admin", 1)
	h.AssignUserRole(t, 1, 1, nil)
	victim := h.CreateTestRole(t, "doomed-role", "about to be deleted", 900)

	racing := core.NewKeyorixCore(storagetest.Hooked(h.Storage, &storagetest.StoreHooks{
		GetRole: func(next corestorage.Storage, ctx context.Context, id uint) (*models.Role, error) {
			role, err := next.GetRole(ctx, id)
			if err == nil && id == victim.ID {
				require.NoError(t, h.DB.Unscoped().Delete(&models.Role{}, victim.ID).Error)
			}
			return role, err
		},
	}))
	_, err := NewRoleService(racing).DeleteRole(adminCtx(), &pb.DeleteRoleRequest{Id: uint32(victim.ID)})
	require.Error(t, err)
	assert.Equal(t, codes.NotFound, status.Code(err), "race loser: %v", err)
}

func TestDeleteUser_UserDeletedConcurrentlyAnswersNotFound(t *testing.T) {
	t.Parallel()
	h := testhelper.NewRBACTestHelper(t)
	t.Cleanup(h.Cleanup)
	h.CreateTestUser(t, "admin", 1)
	h.AssignUserRole(t, 1, 1, nil)
	victim := h.CreateTestUser(t, "race-victim", 2)

	racing := core.NewKeyorixCore(storagetest.Hooked(h.Storage, &storagetest.StoreHooks{
		GetUser: func(next corestorage.Storage, ctx context.Context, id uint) (*models.User, error) {
			u, err := next.GetUser(ctx, id)
			if err == nil && id == victim.ID {
				require.NoError(t, h.DB.Unscoped().Delete(&models.User{}, victim.ID).Error)
			}
			return u, err
		},
	}))
	_, err := NewUserService(racing).DeleteUser(adminCtx(), &pb.DeleteUserRequest{Id: uint32(victim.ID)})
	require.Error(t, err)
	assert.Equal(t, codes.NotFound, status.Code(err), "race loser: %v", err)
}
