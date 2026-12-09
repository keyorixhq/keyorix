package core

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/rotation"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAdminAuthorityRefusalIsTyped pins #5313: requireAdminAuthorityAt's refusal
// matches ErrPermissionDenied, so a transport that surfaces it (SetSecretAutoRotate,
// the /system proxy's RequireAdminAuthorityAt) answers 403 / PermissionDenied
// rather than an internal error. The callers that hide the refusal compare it by
// identity, so it must stay identity-comparable too.
func TestAdminAuthorityRefusalIsTyped(t *testing.T) {
	assert.ErrorIs(t, errAdminAuthorityRequired, ErrPermissionDenied, "the sentinel itself")

	c, db, fixed := rotationExecCore(t)
	seedRotatableSecret(t, db, 1, "key", false, fixed.Add(-24*time.Hour))
	c.SetRotationManager(rotation.NewManager([]rotation.Executor{&fakeExecutor{name: "pg"}}))
	ctx := context.Background()

	// actor 9 holds no role at all, as in TestSetSecretAutoRotate_BindingBackendRequiresAdminAuthority.
	err := c.RequireAdminAuthorityAt(ctx, 9, 0)
	require.Error(t, err)
	assert.True(t, errors.Is(err, errAdminAuthorityRequired), "identity kept for the refusal-hiding callers: %v", err)
	assert.ErrorIs(t, err, ErrPermissionDenied)

	err = c.SetSecretAutoRotate(ctx, 1, AutoRotateSpec{Enabled: true, Backend: "pg", Ref: "app_svc"}, 9)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrPermissionDenied, "binding a rotation backend without admin authority is a permission refusal")
	assert.Contains(t, err.Error(), "admin authority")

	var s models.SecretNode
	require.NoError(t, db.First(&s, 1).Error)
	assert.Empty(t, s.RotationBackend, "the refused bind wrote nothing")
}
