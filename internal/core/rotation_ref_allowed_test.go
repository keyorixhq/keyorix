package core

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/rotation"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// COMMUNITY-FIXES-3 item 4 (F4): enabling auto-rotation with a rotation_ref the backend's
// allowed_refs would refuse at rotation time is refused when it is configured.
func refAllowedCore(t *testing.T) *KeyorixCore {
	t.Helper()
	c, db, fixed := rotationExecCore(t)
	seedRotatableSecret(t, db, 1, "key", false, fixed.Add(-24*time.Hour))
	c.SetRotationManager(rotation.NewManager([]rotation.Executor{
		rotation.NewPostgresExecutor("pg", "", []string{"app_"}),
	}))
	require.NoError(t, db.Create(&models.Role{ID: 1, Name: "project_admin", BypassesPermissionChecks: true}).Error)
	require.NoError(t, db.Create(&models.UserRole{UserID: 9, RoleID: 1, ProjectID: 1}).Error)
	return c
}

func TestSetSecretAutoRotate_RefOutsideAllowedRefsRefusedWhenEnabling(t *testing.T) {
	c := refAllowedCore(t)
	ctx := context.Background()

	err := c.SetSecretAutoRotate(ctx, 1, AutoRotateSpec{Enabled: true, Backend: "pg", Ref: "postgres"}, 9)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrRotationRefRefused)
	assert.Contains(t, err.Error(), "cannot be used with backend")
	assert.Contains(t, err.Error(), "allowed_refs")

	// Nothing was stored by the refused call.
	s, gerr := c.storage.GetSecret(ctx, 1)
	require.NoError(t, gerr)
	assert.False(t, s.AutoRotate)
	assert.Empty(t, s.RotationBackend)

	// A ref inside the allowlist is still accepted.
	require.NoError(t, c.SetSecretAutoRotate(ctx, 1, AutoRotateSpec{Enabled: true, Backend: "pg", Ref: "app_svc"}, 9))
}

func TestSetSecretAutoRotate_DisablingNeverChecksAllowedRefs(t *testing.T) {
	c := refAllowedCore(t)
	ctx := context.Background()
	// allowed_refs may have been narrowed since the binding was made: switching rotation off
	// with the old ref must keep working.
	require.NoError(t, c.SetSecretAutoRotate(ctx, 1, AutoRotateSpec{Enabled: false, Backend: "pg", Ref: "postgres"}, 9))
}

func TestSetSecretAutoRotate_AllowedRefsAnswerNotGivenWithoutAdminAuthority(t *testing.T) {
	c := refAllowedCore(t)
	err := c.SetSecretAutoRotate(context.Background(), 1, AutoRotateSpec{Enabled: true, Backend: "pg", Ref: "postgres"}, 10)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "allowed_refs", "a caller without admin authority must not learn what the backend allows")
}
