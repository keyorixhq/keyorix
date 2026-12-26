// connect_service_project_gate_test.go — ConnectService accepts connect.read held
// in the connector's owning project (decision D-A (b) of FABLE-INFOSEC-AUTHZ-1,
// ADR-082; closes F-082-1), the same decision as the REST routes: a machine
// identity holding connect.read in its own project reads and lists that project's
// connector; another project's connector and an unknown name get the same
// refusal; a caller without connect.read is refused; a global holder still reads
// every connector.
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

// connectGateRefusal is a literal (not core.ConnectReadDeniedMessage) so the test
// compiles against a tree without the fix and fails there on behaviour.
const connectGateRefusal = "held at global scope or in the project that owns the connector"

func TestConnectService_ProjectConnectReadGate(t *testing.T) {
	h := testhelper.NewRBACTestHelper(t)
	t.Cleanup(h.Cleanup)
	// Projects 1 and 2 are seeded by the helper.
	h.CoreService.SetConnectManager(connect.NewManager([]connect.Connector{
		fakeConnector{name: "aws", value: "aws-value"},
		fakeConnector{name: "gcp", value: "gcp-value"},
	}))
	h.CoreService.SetConnectOwnership(map[string]core.ConnectOwnership{
		"aws": {Scope: "project", ProjectID: 1},
		"gcp": {Scope: "project", ProjectID: 2},
	})
	svc := NewConnectService(h.CoreService)

	// Machine 821 holds connect.read in its own project 1.
	h.CreateProjectRoleWithPermissions(t, "f0821-connect-reader", 4821, "connect.read")
	require.NoError(t, h.DB.Create(&models.MachineIdentity{
		ID: 821, ProjectID: 1, Name: "f0821-ci", State: core.MachineActive,
	}).Error)
	require.NoError(t, h.DB.Create(&models.MachineIdentityRole{
		MachineIdentityID: 821, RoleID: 4821, ProjectID: 1,
	}).Error)
	// Machine 822 is in project 1 with a role that does not list connect.read.
	h.CreateProjectRoleWithPermissions(t, "f0821-secrets-only", 4822, "secrets.read")
	require.NoError(t, h.DB.Create(&models.MachineIdentity{
		ID: 822, ProjectID: 1, Name: "f0821-secrets-ci", State: core.MachineActive,
	}).Error)
	require.NoError(t, h.DB.Create(&models.MachineIdentityRole{
		MachineIdentityID: 822, RoleID: 4822, ProjectID: 1,
	}).Error)
	// User 831 holds connect.read globally.
	h.CreateTestUser(t, "f0821-global", 831)
	h.CreateProjectRoleWithPermissions(t, "f0821-connect-global", 4831, "connect.read")
	require.NoError(t, h.DB.Create(&models.UserRole{UserID: 831, RoleID: 4831}).Error)

	machine := p2780MachineCtx(821)

	t.Run("machine reads its own project's connector", func(t *testing.T) {
		resp, err := svc.ReadSecret(machine, readReq("aws", "x"))
		require.NoError(t, err)
		assert.Equal(t, "aws-value", resp.GetValue())
	})

	t.Run("machine lists only its own project's connector", func(t *testing.T) {
		resp, err := svc.ListConnectors(machine, &emptypb.Empty{})
		require.NoError(t, err)
		assert.Equal(t, []string{"aws"}, resp.GetConnectors())
	})

	t.Run("another project's connector and an unknown name get the same refusal", func(t *testing.T) {
		_, errOther := svc.ReadSecret(machine, readReq("gcp", "x"))
		_, errUnknown := svc.ReadSecret(machine, readReq("no-such", "x"))
		require.Error(t, errOther)
		require.Error(t, errUnknown)
		assert.Equal(t, codes.PermissionDenied, status.Code(errOther))
		assert.Contains(t, status.Convert(errOther).Message(), connectGateRefusal)
		assert.Equal(t, status.Convert(errOther).Proto().String(), status.Convert(errUnknown).Proto().String(),
			"another project's connector must be indistinguishable from a missing one")
	})

	for name, c := range map[string]context.Context{
		"project member without connect.read": p2780MachineCtx(822),
		"user without connect.read":           authCtx(7, "nobody"),
	} {
		t.Run(name+" is refused", func(t *testing.T) {
			_, err := svc.ListConnectors(c, &emptypb.Empty{})
			require.Error(t, err)
			assert.Equal(t, codes.PermissionDenied, status.Code(err))
			assert.Contains(t, status.Convert(err).Message(), connectGateRefusal)

			_, err = svc.ReadSecret(c, readReq("aws", "x"))
			require.Error(t, err)
			assert.Equal(t, codes.PermissionDenied, status.Code(err))
			assert.Contains(t, status.Convert(err).Message(), connectGateRefusal)
		})
	}

	t.Run("global holder reads every connector", func(t *testing.T) {
		global := authCtx(831, "f0821-global")
		for connector, want := range map[string]string{"aws": "aws-value", "gcp": "gcp-value"} {
			resp, err := svc.ReadSecret(global, readReq(connector, "x"))
			require.NoError(t, err, connector)
			assert.Equal(t, want, resp.GetValue())
		}
		resp, err := svc.ListConnectors(global, &emptypb.Empty{})
		require.NoError(t, err)
		assert.ElementsMatch(t, []string{"aws", "gcp"}, resp.GetConnectors())
	})
}
