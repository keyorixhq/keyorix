// connect_machine_denied_test.go — F-082-1 (SESSION-FABLE-ADR-AUTHZ-1): the
// Connect read routes gate on connect.read at global scope, and a machine identity
// can only hold roles in its own project, so Connect stays closed to machines.
// Driven through the real router with a real machine bearer token: the 403 must
// carry core.ConnectReadDeniedMessage, which says why, not a bare "Insufficient
// permissions".
package http

import (
	"context"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/identity"
)

func TestConnectRoutes_MachineIdentityRefusedWithExplanation(t *testing.T) {
	require.NoError(t, i18n.InitializeForTesting())
	t.Cleanup(i18n.ResetForTesting)
	c := newFullSchemaTestCore(t)
	ctx := context.Background()

	c.SetBootstrapToken("test-bootstrap-token")
	_, err := c.BootstrapSystem(ctx, &core.BootstrapRequest{
		Username: "testadmin", Email: "testadmin@example.com",
		Password: "TestPassword123!", Token: "test-bootstrap-token",
	})
	require.NoError(t, err)
	admin, err := c.GetUserByEmail(ctx, "testadmin@example.com")
	require.NoError(t, err)
	projects, err := c.ListProjects(ctx)
	require.NoError(t, err)
	require.NotEmpty(t, projects)
	project := projects[0]

	perms, err := c.Storage().ListPermissions(ctx)
	require.NoError(t, err)
	var connectRead uint
	for _, p := range perms {
		if p.Name == "connect.read" {
			connectRead = p.ID
		}
	}
	require.NotZero(t, connectRead, "connect.read must be seeded")
	name, err := identity.NewFoldedName("f0821-connect-reader")
	require.NoError(t, err)
	role, err := c.Storage().CreateRole(ctx, name, "connect.read only")
	require.NoError(t, err)
	require.NoError(t, c.AssignPermissionToRole(ctx, admin.ID, role.ID, connectRead, false))

	mi, err := c.CreateMachineIdentity(ctx, project.ID, "f0821-ci", "ci", "", "", admin.ID, 0)
	require.NoError(t, err)
	tok, err := c.IssueMachineToken(ctx, project.ID, mi.ID, admin.ID, core.IssueMachineTokenParams{Name: "f0821-token"})
	require.NoError(t, err)
	require.NoError(t, c.AssignMachineRole(ctx, mi.ID, role.ID, core.Scope{ProjectID: project.ID}, admin.ID, false))
	// The structural blocker: a machine identity cannot be given the role globally.
	require.Error(t, c.AssignMachineRole(ctx, mi.ID, role.ID, core.Scope{}, admin.ID, false),
		"premise: a machine identity must not be able to hold a global role")

	srv := newSecretsMachineTestServer(t, c)
	t.Cleanup(srv.Close)

	for _, rt := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/connect/connectors"},
		{http.MethodPost, "/api/v1/connect/aws/secret:read"},
	} {
		code, body := doMachineRequest(t, srv, tok.PlainToken, rt.method, rt.path, []byte(`{"ref":"x"}`))
		assert.Equal(t, http.StatusForbidden, code, "%s %s: %s", rt.method, rt.path, body)
		assert.Contains(t, body, "Machine identities hold roles only in their own project",
			"%s %s: the refusal must say why a machine cannot use Connect: %s", rt.method, rt.path, body)
	}
}
