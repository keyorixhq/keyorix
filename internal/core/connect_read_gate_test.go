// connect_read_gate_test.go — the connect.read gate of the Connect read surface
// (connect_read_gate.go, decision D-A (b) of FABLE-INFOSEC-AUTHZ-1): connect.read
// at global scope, or in the project that owns the connector, through a role that
// lists it. Uses connectRBACCore so role scopes resolve through the real
// (in-memory) store.
package core

import (
	"context"
	"testing"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

const (
	gateProjectA = 42 // owns connector "aws"
	gateProjectB = 43 // owns connector "gcp"
)

// connectGateCore wires three connectors: aws owned by project A, gcp owned by
// project B, and plat with scope: platform.
func connectGateCore(t *testing.T) (*KeyorixCore, *gorm.DB) {
	t.Helper()
	c, db := connectRBACCore(t,
		fakeConnector{name: "aws", val: "aws-value"},
		fakeConnector{name: "gcp", val: "gcp-value"},
		fakeConnector{name: "plat", val: "plat-value"},
	)
	c.SetConnectOwnership(map[string]ConnectOwnership{
		"aws":  {Scope: "project", ProjectID: gateProjectA},
		"gcp":  {Scope: "project", ProjectID: gateProjectB},
		"plat": {Scope: "platform"},
	})
	seedLiveProjects(t, db, gateProjectA, gateProjectB)
	return c, db
}

// seedRolePermission grants roleID the named permission, creating the permission
// row on first use in this DB.
func seedRolePermission(t *testing.T, db *gorm.DB, roleID uint, name string) {
	t.Helper()
	perm := models.Permission{Name: name, Description: "test", Resource: "connect", Action: name}
	require.NoError(t, db.Where(models.Permission{Name: name}).FirstOrCreate(&perm).Error)
	require.NoError(t, db.Create(&models.RolePermission{RoleID: roleID, PermissionID: perm.ID}).Error)
}

// gateVerdict is AuthorizeConnectRead's answer for one connector.
type gateVerdict struct {
	allowed bool
	mfa     uint
}

func readGate(t *testing.T, c *KeyorixCore, ctx context.Context, actorType string, id uint, connector string) gateVerdict {
	t.Helper()
	allowed, mfa, err := c.AuthorizeConnectRead(ctx, actorType, id, connector)
	require.NoError(t, err)
	return gateVerdict{allowed, mfa}
}

// A user holding connect.read in project A passes for project A's connector only:
// not project B's, not the platform connector, not an unknown name; ListConnectors
// names only project A's connector and the read itself goes through.
func TestConnectReadGate_ProjectHolderReachesOwnProjectOnly(t *testing.T) {
	t.Parallel()
	c, db := connectGateCore(t)
	ctx := context.Background()
	seedRoleForUserAtProject(t, db, 1, 10, "connect-reader", gateProjectA)
	seedRolePermission(t, db, 10, permConnectRead)

	assert.Equal(t, gateVerdict{true, gateProjectA}, readGate(t, c, ctx, ActorTypeUser, 1, "aws"), "own project's connector, project MFA applies")
	assert.Equal(t, gateVerdict{}, readGate(t, c, ctx, ActorTypeUser, 1, "gcp"), "another project's connector")
	assert.Equal(t, gateVerdict{}, readGate(t, c, ctx, ActorTypeUser, 1, "plat"), "platform connector needs the global grant")
	assert.Equal(t, gateVerdict{}, readGate(t, c, ctx, ActorTypeUser, 1, "no-such"), "unknown name answers like another project's connector")

	authority, err := c.ConnectReadAuthorityFor(ctx, ActorTypeUser, 1)
	require.NoError(t, err)
	assert.Equal(t, ConnectReadAuthority{Projects: []uint{gateProjectA}}, authority)
	names, err := c.ConnectListableConnectorNames(ctx, ActorTypeUser, 1, authority)
	require.NoError(t, err)
	assert.Equal(t, []string{"aws"}, names)

	val, err := c.ReadFederatedSecret(ctx, ActorTypeUser, 1, "aws", "ref")
	require.NoError(t, err)
	assert.Equal(t, "aws-value", val)
}

// The refusals: a project member whose role does not list connect.read, a project_admin (the admin bypass is not a connect.read
// grant on the project path), and an environment-scoped grant.
func TestConnectReadGate_Refusals(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		setup func(t *testing.T, db *gorm.DB)
	}{
		{"project member without connect.read", func(t *testing.T, db *gorm.DB) {
			seedRoleForUserAtProject(t, db, 1, 10, "project-member", gateProjectA)
			seedRolePermission(t, db, 10, "secrets.read")
		}},
		{"project_admin without an explicit connect.read", func(t *testing.T, db *gorm.DB) {
			seedRoleForUserAtProject(t, db, 1, 10, "project_admin", gateProjectA)
		}},
		{"connect.read held only at an environment of the project", func(t *testing.T, db *gorm.DB) {
			require.NoError(t, db.Create(&models.Environment{ID: 5, Name: "prod", ProjectID: gateProjectA}).Error)
			require.NoError(t, db.Create(&models.Role{ID: 10, Name: "env-reader"}).Error)
			require.NoError(t, db.Create(&models.UserRole{UserID: 1, RoleID: 10, ProjectID: gateProjectA, EnvironmentID: 5}).Error)
			seedRolePermission(t, db, 10, permConnectRead)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, db := connectGateCore(t)
			ctx := context.Background()
			tc.setup(t, db)
			for _, connector := range []string{"aws", "gcp", "plat", "no-such"} {
				assert.Equal(t, gateVerdict{}, readGate(t, c, ctx, ActorTypeUser, 1, connector), connector)
			}
			authority, err := c.ConnectReadAuthorityFor(ctx, ActorTypeUser, 1)
			require.NoError(t, err)
			assert.False(t, authority.Allowed(), "refused on list too")
		})
	}
}

// A member of another project holding connect.read there is refused project A's
// connector and lists only its own project's.
func TestConnectReadGate_OtherProjectMemberReachesOnlyItsProject(t *testing.T) {
	t.Parallel()
	c, db := connectGateCore(t)
	ctx := context.Background()
	seedRoleForUserAtProject(t, db, 1, 10, "connect-reader", gateProjectB)
	seedRolePermission(t, db, 10, permConnectRead)
	assert.Equal(t, gateVerdict{}, readGate(t, c, ctx, ActorTypeUser, 1, "aws"))
	assert.Equal(t, gateVerdict{true, gateProjectB}, readGate(t, c, ctx, ActorTypeUser, 1, "gcp"))
	authority, err := c.ConnectReadAuthorityFor(ctx, ActorTypeUser, 1)
	require.NoError(t, err)
	names, err := c.ConnectListableConnectorNames(ctx, ActorTypeUser, 1, authority)
	require.NoError(t, err)
	assert.Equal(t, []string{"gcp"}, names)
}

// A global connect.read holder keeps the pre-D-A behaviour: every connector its
// ownership allows, no project MFA from the gate.
func TestConnectReadGate_GlobalHolderUnchanged(t *testing.T) {
	t.Parallel()
	c, db := connectGateCore(t)
	ctx := context.Background()
	seedRoleForUser(t, db, 1, 10, "connect-global")
	seedRolePermission(t, db, 10, permConnectRead)
	seedRolePermission(t, db, 10, "connect.platform.use")

	for _, connector := range []string{"aws", "gcp", "plat", "no-such"} {
		assert.Equal(t, gateVerdict{true, 0}, readGate(t, c, ctx, ActorTypeUser, 1, connector), connector)
	}
	authority, err := c.ConnectReadAuthorityFor(ctx, ActorTypeUser, 1)
	require.NoError(t, err)
	assert.Equal(t, ConnectReadAuthority{Global: true}, authority)
	names, err := c.ConnectListableConnectorNames(ctx, ActorTypeUser, 1, authority)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"aws", "gcp", "plat"}, names)
}

// A global admin keeps reaching Connect through the admin bypass at global scope,
// as before: the bypass is only ignored on the project path.
func TestConnectReadGate_GlobalAdminBypassUnchanged(t *testing.T) {
	t.Parallel()
	c, db := connectGateCore(t)
	seedRoleForUser(t, db, 1, 10, "system_admin")
	assert.Equal(t, gateVerdict{true, 0}, readGate(t, c, context.Background(), ActorTypeUser, 1, "aws"))
}

// A connect.read role reached through a group at the project counts, as it does
// for every other permission.
func TestConnectReadGate_GroupGrantAtProject(t *testing.T) {
	t.Parallel()
	c, db := connectGateCore(t)
	require.NoError(t, db.Create(&models.Role{ID: 10, Name: "connect-reader"}).Error)
	seedRolePermission(t, db, 10, permConnectRead)
	require.NoError(t, db.Create(&models.Group{ID: 3, Name: "team-a"}).Error)
	require.NoError(t, db.Create(&models.UserGroup{UserID: 1, GroupID: 3}).Error)
	require.NoError(t, db.Create(&models.GroupRole{GroupID: 3, RoleID: 10, ProjectID: gateProjectA}).Error)

	ctx := context.Background()
	assert.Equal(t, gateVerdict{true, gateProjectA}, readGate(t, c, ctx, ActorTypeUser, 1, "aws"))
	assert.Equal(t, gateVerdict{}, readGate(t, c, ctx, ActorTypeUser, 1, "gcp"))
}

// A machine identity holding connect.read in its own project reaches that
// project's connector (F-082-1 closed) and nothing else; one holding a role
// without connect.read there is refused.
func TestConnectReadGate_MachineIdentityProjectGrant(t *testing.T) {
	t.Parallel()
	c, db := connectGateCore(t)
	ctx := context.Background()
	require.NoError(t, db.Create(&models.Role{ID: 10, Name: "connect-reader"}).Error)
	seedRolePermission(t, db, 10, permConnectRead)
	require.NoError(t, db.Create(&models.Role{ID: 11, Name: "secrets-only"}).Error)
	seedRolePermission(t, db, 11, "secrets.read")
	require.NoError(t, db.Create(&models.MachineIdentityRole{MachineIdentityID: 7, RoleID: 10, ProjectID: gateProjectA}).Error)
	require.NoError(t, db.Create(&models.MachineIdentityRole{MachineIdentityID: 8, RoleID: 11, ProjectID: gateProjectA}).Error)

	assert.Equal(t, gateVerdict{true, gateProjectA}, readGate(t, c, ctx, ActorTypeMachine, 7, "aws"))
	assert.Equal(t, gateVerdict{}, readGate(t, c, ctx, ActorTypeMachine, 7, "gcp"))
	assert.Equal(t, gateVerdict{}, readGate(t, c, ctx, ActorTypeMachine, 7, "plat"))
	assert.Equal(t, gateVerdict{}, readGate(t, c, ctx, ActorTypeMachine, 8, "aws"))

	authority, err := c.ConnectReadAuthorityFor(ctx, ActorTypeMachine, 7)
	require.NoError(t, err)
	names, err := c.ConnectListableConnectorNames(ctx, ActorTypeMachine, 7, authority)
	require.NoError(t, err)
	assert.Equal(t, []string{"aws"}, names)
}

// A PAT restricted to project B, owned by a global connect.read holder, reaches
// project B's connector and nothing else: it neither reads nor lists project A's
// connector or the platform connector (ADR-042).
func TestConnectReadGate_ProjectRestrictedPATStaysInItsProject(t *testing.T) {
	t.Parallel()
	c, db := connectGateCore(t)
	seedRoleForUser(t, db, 1, 10, "connect-global")
	seedRolePermission(t, db, 10, permConnectRead)
	seedRolePermission(t, db, 10, "connect.platform.use")
	ctx := WithPATRestriction(context.Background(), &PATRestriction{ProjectID: gateProjectB})

	assert.Equal(t, gateVerdict{}, readGate(t, c, ctx, ActorTypeUser, 1, "aws"))
	assert.Equal(t, gateVerdict{}, readGate(t, c, ctx, ActorTypeUser, 1, "plat"))
	assert.Equal(t, gateVerdict{true, gateProjectB}, readGate(t, c, ctx, ActorTypeUser, 1, "gcp"))

	authority, err := c.ConnectReadAuthorityFor(ctx, ActorTypeUser, 1)
	require.NoError(t, err)
	assert.Equal(t, ConnectReadAuthority{Projects: []uint{gateProjectB}}, authority)
	names, err := c.ConnectListableConnectorNames(ctx, ActorTypeUser, 1, authority)
	require.NoError(t, err)
	assert.Equal(t, []string{"gcp"}, names)
}

// A storage fault during the project lookup is an error, never a pass.
func TestConnectReadGate_LookupFaultFailsClosed(t *testing.T) {
	t.Parallel()
	c, db := connectGateCore(t)
	seedRoleForUserAtProject(t, db, 1, 10, "connect-reader", gateProjectA)
	seedRolePermission(t, db, 10, permConnectRead)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	require.NoError(t, sqlDB.Close())

	allowed, _, err := c.AuthorizeConnectRead(context.Background(), ActorTypeUser, 1, "aws")
	require.Error(t, err)
	assert.False(t, allowed)
	authority, err := c.ConnectReadAuthorityFor(context.Background(), ActorTypeUser, 1)
	require.Error(t, err)
	assert.False(t, authority.Allowed())
}

// With Connect disabled there is no connector to own, so only the global grant
// passes (and the routes answer as before).
func TestConnectReadGate_ConnectDisabled(t *testing.T) {
	t.Parallel()
	c, db := connectRBACCore(t)
	seedLiveProjects(t, db, gateProjectA)
	seedRoleForUserAtProject(t, db, 1, 10, "connect-reader", gateProjectA)
	seedRolePermission(t, db, 10, permConnectRead)
	assert.Equal(t, gateVerdict{}, readGate(t, c, context.Background(), ActorTypeUser, 1, "aws"))
}
