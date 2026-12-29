package services

// CORE-AUTHZ-LOWS-1 item 1: gRPC parity for REST's POST /user-roles SoD answer
// (TestAssignRole_SoDRefusalIs403WithPolicyReason in server/http/handlers). A grant refused by a
// separation-of-duties policy was an untyped error, so AssignRole answered Internal; it is a
// refusal and answers PermissionDenied with the RPC's fixed client text (no policy or permission
// name, GRPC-003).

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	pb "github.com/keyorixhq/keyorix/server/proto/pb"
)

func TestRoleService_AssignRole_SoDRefusalIsPermissionDenied(t *testing.T) {
	svc, h := newRoleService(t)
	require.NoError(t, h.DB.AutoMigrate(&models.SoDPolicy{}, &models.AuditEvent{}))
	const editorRoleID = 3 // secrets.read, secrets.write, users.read

	target := h.CreateTestUser(t, "sod-refusal-target", 507)
	h.AssignUserRole(t, target.ID, viewerRoleID, nil) // secrets.read, users.read
	_, err := h.CoreService.CreateSoDPolicy(t.Context(), 1, "read-vs-write", "", "secrets.read", "secrets.write")
	require.NoError(t, err)

	_, err = svc.AssignRole(roleAdminCtx(), &pb.AssignRoleRequest{UserId: intToU32(int(target.ID)), RoleId: editorRoleID})
	assert.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
	assert.Equal(t, "insufficient privileges for this operation", status.Convert(err).Message())

	got, gerr := svc.GetUserRoles(roleAdminCtx(), &pb.GetUserRolesRequest{UserId: intToU32(int(target.ID))})
	require.NoError(t, gerr)
	for _, r := range got.GetRoles() {
		assert.NotEqual(t, uint32(editorRoleID), r.GetId(), "the refused grant must not be written")
	}
}
