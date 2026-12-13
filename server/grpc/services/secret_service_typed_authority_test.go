package services

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	pb "github.com/keyorixhq/keyorix/server/proto/pb"
)

// #5313: unbinding a rotation backend needs admin authority on the project, not just
// secrets.write. The refusal is typed (core.ErrPermissionDenied), so SetSecretAutoRotate
// answers PermissionDenied with the fixed text, not Internal, and the binding stays.
func TestSecretService_SetSecretAutoRotate_UnbindWithoutAdminAuthorityIsPermissionDenied(t *testing.T) {
	r := newSecretTestRig(t)
	owner := authCtx(1, "writer", "secrets.write", "secrets.read")
	sec := r.createSecret(t, owner, "rotatable", "v")
	require.NoError(t, r.db.Model(&models.SecretNode{}).Where("id = ?", sec.GetId()).
		Updates(map[string]any{"rotation_backend": "pg", "rotation_ref": "app_svc"}).Error)

	// User 2 holds secrets.write at project 1 only, with no admin role.
	require.NoError(t, r.db.Create(&models.User{ID: 2, Username: "editor", Email: "editor@example.com", AccountState: "active"}).Error)
	require.NoError(t, r.db.Create(&models.Role{ID: writerRoleID + 1, Name: "editor"}).Error)
	require.NoError(t, r.db.Create(&models.RolePermission{RoleID: writerRoleID + 1, PermissionID: 2}).Error)
	require.NoError(t, r.db.Create(&models.UserRole{UserID: 2, RoleID: writerRoleID + 1, ProjectID: 1}).Error)

	_, err := r.svc.SetSecretAutoRotate(authCtx(2, "editor", "secrets.write"),
		&pb.SetSecretAutoRotateRequest{Id: sec.GetId(), Enabled: false})
	require.Error(t, err)
	assert.Equal(t, codes.PermissionDenied, status.Code(err), "err: %v", err)
	assert.NotContains(t, status.Convert(err).Message(), "admin authority", "fixed text, not the core error")

	var s models.SecretNode
	require.NoError(t, r.db.First(&s, sec.GetId()).Error)
	assert.Equal(t, "pg", s.RotationBackend, "the refused unbind wrote nothing")
}
