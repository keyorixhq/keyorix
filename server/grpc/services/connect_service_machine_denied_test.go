// connect_service_machine_denied_test.go — F-082-1 (SESSION-FABLE-ADR-AUTHZ-1):
// connect.read is checked at global scope and a machine identity can only hold
// roles in its own project, so Connect stays closed to machines. The refusal must
// say so (core.ConnectReadDeniedMessage) instead of a bare "insufficient
// permissions", for a machine that holds connect.read at its project and for a
// user without the permission alike.
package services

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/keyorixhq/keyorix/internal/connect"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/testhelper"
)

// connectMachineRefusal is a literal (not core.ConnectReadDeniedMessage) so the
// test compiles against a tree without the fix and fails there on behaviour.
const connectMachineRefusal = "Machine identities hold roles only in their own project"

func TestConnectService_MachineWithProjectConnectRead_RefusedWithExplanation(t *testing.T) {
	h := testhelper.NewRBACTestHelper(t)
	t.Cleanup(h.Cleanup)
	h.CoreService.SetConnectManager(connect.NewManager([]connect.Connector{
		fakeConnector{name: "aws", value: "s3cr3t"},
	}))
	h.CoreService.SetConnectOwnership(map[string]core.ConnectOwnership{"aws": {Scope: "project", ProjectID: 1}})
	svc := NewConnectService(h.CoreService)

	// Project 1 is seeded by the helper.
	h.CreateProjectRoleWithPermissions(t, "f0821-connect-reader", 4821, "connect.read")
	require.NoError(t, h.DB.Create(&models.MachineIdentity{
		ID: 821, ProjectID: 1, Name: "f0821-ci", State: core.MachineActive,
	}).Error)
	require.NoError(t, h.DB.Create(&models.MachineIdentityRole{
		MachineIdentityID: 821, RoleID: 4821, ProjectID: 1,
	}).Error)

	// Premise: the machine does hold connect.read, at its own project. Only the
	// global scope of the gate refuses it.
	held, err := h.CoreService.AuthorizePrincipal(p2780MachineCtx(821), core.ActorTypeMachine, 821, "connect.read", core.Scope{ProjectID: 1})
	require.NoError(t, err)
	require.True(t, held, "fixture: the machine must hold connect.read at project 1")

	for name, c := range map[string]context.Context{
		"machine with connect.read at its project": p2780MachineCtx(821),
		"user without connect.read":                authCtx(7, "nobody"),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := svc.ListConnectors(c, &emptypb.Empty{})
			require.Error(t, err)
			assert.Equal(t, codes.PermissionDenied, status.Code(err))
			assert.Contains(t, status.Convert(err).Message(), connectMachineRefusal)

			_, err = svc.ReadSecret(c, readReq("aws", "x"))
			require.Error(t, err)
			assert.Equal(t, codes.PermissionDenied, status.Code(err))
			assert.Contains(t, status.Convert(err).Message(), connectMachineRefusal)
		})
	}
}
