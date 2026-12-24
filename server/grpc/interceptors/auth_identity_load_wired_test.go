package interceptors

// auth_identity_load_wired_test.go — #6003 through the real interceptor (the
// classifier itself: auth_identity_load_unavailable_test.go). Uses no symbol the
// fix added, so it runs, and fails, against the code before the fix.

import (
	"context"
	"testing"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Through the real interceptor: a valid PAT whose owner's permissions cannot be
// read (role_permissions dropped after minting; the token, user and role rows
// are intact) is refused Unavailable and the handler is not reached.
func TestAuthInterceptor_IdentityLoadStorageFault_IsUnavailable(t *testing.T) {
	h := setupAuthHelper(t)
	defer h.Cleanup()
	require.NoError(t, h.DB.AutoMigrate(&models.PersonalAccessToken{}))

	h.CreateTestUser(t, "grpc-6003", 9603)
	res, err := h.CoreService.CreateOwnPAT(context.Background(), 9603, "ci-6003", nil, nil, 0, 0, nil)
	require.NoError(t, err)
	require.NoError(t, h.DB.Migrator().DropTable(&models.RolePermission{}))

	reached := false
	interceptor := AuthInterceptor(h.CoreService, false)
	_, err = interceptor(bearerCtxFromIP(res.PlainToken, "198.51.100.63"), nil,
		&grpc.UnaryServerInfo{FullMethod: secretMethod},
		func(context.Context, any) (any, error) { reached = true; return "ok", nil })
	require.Error(t, err)
	assert.Equal(t, codes.Unavailable, status.Code(err), "an identity-load storage fault is retryable, got %v", err)
	assert.Equal(t, "authorization temporarily unavailable, please retry", status.Convert(err).Message())
	assert.False(t, reached)
}
