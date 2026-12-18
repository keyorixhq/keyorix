// machine_agent_identity.go — rules that apply only to a machine identity of type
// `agent` (ADR-061 Amendment 1).
package core

import (
	"context"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// ErrAgentAdminRoleDenied is returned when an administrative role is granted to
// an `agent` identity. The text names what to grant instead.
var ErrAgentAdminRoleDenied = newPermissionSentinel("an agent identity cannot hold an administrative role; grant " +
	roleProjectAgent + " and, where a static value is needed, " + roleProjectAgentStaticValues)

// requireAgentRoleNotAdministrative refuses the grant of an administrative role
// to an `agent` identity (ADR-061 Amendment 1 §2 b, risk R7): a role named in
// adminRoleNames, a role with the ADR-084 bypass flag, or an admin-tier bundle
// (roleIsAdminTier, the test requireMachinePrivilegeCeiling applies). It sits
// next to the grant-ceiling check in AssignMachineRole and runs before any
// write. Identities of any other type are unaffected. A lookup failure refuses
// the grant (fail closed): it is never read as "not administrative".
func (c *KeyorixCore) requireAgentRoleNotAdministrative(ctx context.Context, m *models.MachineIdentity, role *models.Role) error {
	if m.IdentityType != MachineTypeAgent {
		return nil
	}
	if isAdminRoleName(role.Name) {
		return ErrAgentAdminRoleDenied
	}
	bypass, err := c.roleSetContainsAdmin(ctx, []uint{role.ID})
	if err != nil {
		return grantCeilingReadFault("failed to check whether the role is administrative", err)
	}
	if bypass {
		return ErrAgentAdminRoleDenied
	}
	perms, err := c.storage.GetRolePermissions(ctx, role.ID)
	if err != nil {
		return grantCeilingReadFault("failed to resolve role permissions", err)
	}
	if roleIsAdminTier(perms) {
		return ErrAgentAdminRoleDenied
	}
	return nil
}
