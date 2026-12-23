package services

import (
	"context"
	"testing"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/server/grpc/interceptors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// TestReauthorizeAuditStream_ImpersonatingAdminAccountState: the audit
// stream's re-auth tick refuses an impersonation stream whose admin is in a
// restricted account state (pending_first_login, password_reset_required), as
// it refuses a suspended one, with PermissionDenied (a verdict, not
// Unavailable). The admin (user 1) holds super_admin, so the ceiling alone
// would pass; an active admin stays accepted.
func TestReauthorizeAuditStream_ImpersonatingAdminAccountState(t *testing.T) {
	cases := []struct {
		state  string
		refuse bool
	}{
		{core.AccountPasswordResetRequired, true},
		{core.AccountPendingFirstLogin, true},
		{core.AccountSuspended, true},
		{core.AccountActive, false},
	}
	for _, tc := range cases {
		t.Run(tc.state, func(t *testing.T) {
			svc, h := newAuditServiceWithMachineUser(t)

			require.NoError(t, h.DB.Create(&models.User{
				ID: 5, Username: "impersonated", Email: "impersonated@example.com", IsActive: true,
			}).Error)
			require.NoError(t, h.DB.Create(&models.UserRole{UserID: 5, RoleID: 1}).Error) // super_admin
			require.NoError(t, h.DB.Model(&models.User{}).Where("id = ?", 1).
				Update("account_state", tc.state).Error)

			admin := uint(1)
			actor := &interceptors.UserContext{
				UserID: 5, Username: "impersonated", Permissions: []string{"audit.read"},
				ImpersonatedBy: &admin,
			}
			ctx := context.WithValue(context.Background(), interceptors.GetUserContextKey(), actor)
			err := svc.reauthorizeAuditStream(ctx, actor)
			if !tc.refuse {
				require.NoError(t, err)
				return
			}
			require.Error(t, err, "admin in state %q must be refused", tc.state)
			assert.Equal(t, codes.PermissionDenied, status.Code(err))
		})
	}
}
