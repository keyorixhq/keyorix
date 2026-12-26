// connect_project_gate_test.go — the Connect read routes accept connect.read held
// in the connector's owning project (decision D-A (b) of FABLE-INFOSEC-AUTHZ-1,
// ADR-082; closes F-082-1). Driven through the real router with real machine
// bearer tokens: a machine identity holding connect.read in its own project reads
// and lists that project's connector; another project's connector, an unknown
// name, and a machine whose project role lacks connect.read are refused with the
// same fixed 403.
package http

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/connect"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/identity"
)

// connectGateRefusal is a literal (not core.ConnectReadDeniedMessage) so the test
// compiles against a tree without the fix and fails there on behaviour.
const connectGateRefusal = "held at global scope or in the project that owns the connector"

func TestConnectRoutes_MachineIdentityProjectConnectRead(t *testing.T) {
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

	// aws belongs to the machines' project; gcp to another project.
	c.SetConnectManager(connect.NewManager([]connect.Connector{
		crsFakeConnector{nameV: "aws", val: "aws-value"},
		crsFakeConnector{nameV: "gcp", val: "gcp-value"},
	}))
	c.SetConnectOwnership(map[string]core.ConnectOwnership{
		"aws": {Scope: "project", ProjectID: project.ID},
		"gcp": {Scope: "project", ProjectID: project.ID + 1000},
	})

	perms, err := c.Storage().ListPermissions(ctx)
	require.NoError(t, err)
	var connectRead, secretsRead uint
	for _, p := range perms {
		switch p.Name {
		case "connect.read":
			connectRead = p.ID
		case "secrets.read":
			secretsRead = p.ID
		}
	}
	require.NotZero(t, connectRead, "connect.read must be seeded")
	require.NotZero(t, secretsRead, "secrets.read must be seeded")

	newRole := func(roleName string, permID uint) uint {
		name, err := identity.NewFoldedName(roleName)
		require.NoError(t, err)
		role, err := c.Storage().CreateRole(ctx, name, roleName)
		require.NoError(t, err)
		require.NoError(t, c.AssignPermissionToRole(ctx, admin.ID, role.ID, permID, false))
		return role.ID
	}
	newMachine := func(machineName string, roleID uint) string {
		mi, err := c.CreateMachineIdentity(ctx, project.ID, machineName, "ci", "", "", admin.ID, 0)
		require.NoError(t, err)
		tok, err := c.IssueMachineToken(ctx, project.ID, mi.ID, admin.ID, core.IssueMachineTokenParams{Name: machineName + "-token"})
		require.NoError(t, err)
		require.NoError(t, c.AssignMachineRole(ctx, mi.ID, roleID, core.Scope{ProjectID: project.ID}, admin.ID, false))
		return tok.PlainToken
	}
	reader := newMachine("connect-ci", newRole("connect-reader", connectRead))
	noConnect := newMachine("secrets-ci", newRole("secrets-only", secretsRead))

	srv := newSecretsMachineTestServer(t, c)
	t.Cleanup(srv.Close)
	readBody := []byte(`{"ref":"x"}`)

	t.Run("reads its own project's connector", func(t *testing.T) {
		code, body := doMachineRequest(t, srv, reader, http.MethodPost, "/api/v1/connect/aws/secret:read", readBody)
		require.Equal(t, http.StatusOK, code, body)
		assert.Contains(t, body, "aws-value")
	})

	t.Run("lists only its own project's connector", func(t *testing.T) {
		code, body := doMachineRequest(t, srv, reader, http.MethodGet, "/api/v1/connect/connectors", nil)
		require.Equal(t, http.StatusOK, code, body)
		var resp struct {
			Data struct {
				Connectors []string `json:"connectors"`
			} `json:"data"`
		}
		require.NoError(t, json.Unmarshal([]byte(body), &resp), body)
		assert.Equal(t, []string{"aws"}, resp.Data.Connectors)
	})

	t.Run("another project's connector and an unknown name get the same refusal", func(t *testing.T) {
		codeOther, bodyOther := doMachineRequest(t, srv, reader, http.MethodPost, "/api/v1/connect/gcp/secret:read", readBody)
		codeUnknown, bodyUnknown := doMachineRequest(t, srv, reader, http.MethodPost, "/api/v1/connect/no-such/secret:read", readBody)
		assert.Equal(t, http.StatusForbidden, codeOther, bodyOther)
		assert.Equal(t, http.StatusForbidden, codeUnknown, bodyUnknown)
		assert.Contains(t, bodyOther, connectGateRefusal)
		assert.Equal(t, bodyOther, bodyUnknown, "another project's connector must be indistinguishable from a missing one")
		assert.NotContains(t, bodyOther, "gcp-value")
	})

	t.Run("project member without connect.read is refused", func(t *testing.T) {
		for _, rt := range []struct{ method, path string }{
			{http.MethodGet, "/api/v1/connect/connectors"},
			{http.MethodPost, "/api/v1/connect/aws/secret:read"},
		} {
			code, body := doMachineRequest(t, srv, noConnect, rt.method, rt.path, readBody)
			assert.Equal(t, http.StatusForbidden, code, "%s %s: %s", rt.method, rt.path, body)
			assert.Contains(t, body, connectGateRefusal, "%s %s", rt.method, rt.path)
			assert.NotContains(t, body, "aws-value")
		}
	})
}
