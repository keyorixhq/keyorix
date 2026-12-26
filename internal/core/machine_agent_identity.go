// machine_agent_identity.go — rules that apply only to a machine identity of type
// `agent` (ADR-061 Amendment 1).
package core

import (
	"context"
	"fmt"
	"strings"

	"github.com/keyorixhq/keyorix/internal/core/storage"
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
	if roleGrantsAgentForbiddenPermission(perms) {
		return ErrAgentAdminRoleDenied
	}
	return nil
}

// roleGrantsAgentForbiddenPermission is the test every agent grant and role
// edit applies: the admin tier (roleIsAdminTier) or secrets.write. An agent may
// not hold secrets.write (ADR-061 Amendment 1 §2 b, owner decision 2026-12-25);
// roleIsAdminTier itself stays as it is because it also drives the access review.
func roleGrantsAgentForbiddenPermission(perms []*models.Permission) bool {
	if roleIsAdminTier(perms) {
		return true
	}
	for _, p := range perms {
		if p.Name == permSecretsWrite || (p.Resource == "secrets" && p.Action == "write") {
			return true
		}
	}
	return false
}

// requireAgentRoleNotAdministrativeOn is the admin-tier half of
// requireAgentRoleNotAdministrative, re-run inside the grant's transaction with
// the role row locked (#5811). The same lock is taken by a role edit that adds
// a permission (requireNoAgentHoldsAdminWidening), so a widening and an agent
// grant of the same role cannot both pass against each other's stale state.
// The name and bypass-flag halves need no re-check: no role edit changes a
// role's name or its bypass flag (only BootstrapSystem sets the flag).
func requireAgentRoleNotAdministrativeOn(ctx context.Context, tx storage.Storage, m *models.MachineIdentity, roleID uint) error {
	if m.IdentityType != MachineTypeAgent {
		return nil
	}
	if _, err := tx.LockRoleForUpdate(ctx, roleID); err != nil {
		return err
	}
	perms, err := tx.GetRolePermissions(ctx, roleID)
	if err != nil {
		return grantCeilingReadFault("failed to resolve role permissions", err)
	}
	if roleGrantsAgentForbiddenPermission(perms) {
		return ErrAgentAdminRoleDenied
	}
	return nil
}

// ErrAgentRoleWideningDenied is returned when a role edit would give an
// administrative permission to a role an `agent` identity holds (#5811). The
// returned error wraps it and names the role, the permissions and the number
// of agent identities that hold the role.
var ErrAgentRoleWideningDenied = newPermissionSentinel("an agent identity cannot hold an administrative permission")

// requireNoAgentHoldsAdminWidening refuses, inside the role edit's transaction
// tx and with the role row locked by the caller, adding any admin-tier
// permission (roleIsAdminTier, the test the grant-time check applies) to a role
// that an `agent` identity holds at any scope (ADR-061 Amendment 1 §2 b). Every
// agent holding the role counts, whatever its state: a suspended agent can be
// resumed, and the remedy (remove the role from the agent) works in every state.
// Adding non-administrative permissions is not affected, nor is any role no
// agent holds. A lookup failure refuses the edit (fail closed).
//
// There is no matching use-time check: see INV-CORE-agent-role-widening-refused
// for why the value-release gate and this edit-time refusal leave none needed.
func requireNoAgentHoldsAdminWidening(ctx context.Context, tx storage.Storage, role *models.Role, added []*models.Permission) error {
	var admin []string
	for _, p := range added {
		if roleGrantsAgentForbiddenPermission([]*models.Permission{p}) {
			admin = append(admin, p.Name)
		}
	}
	if len(admin) == 0 {
		return nil
	}
	n, err := countAgentsHoldingRole(ctx, tx, role.ID)
	if err != nil {
		return grantCeilingReadFault("failed to check which agent identities hold the role", err)
	}
	if n == 0 {
		return nil
	}
	holders := "1 agent identity"
	if n > 1 {
		holders = fmt.Sprintf("%d agent identities", n)
	}
	return fmt.Errorf("cannot add %s to role %q: the role is held by %s and %w; remove the role from those agents first, or add the permission to a role no agent holds",
		strings.Join(admin, ", "), role.Name, holders, ErrAgentRoleWideningDenied)
}

// requireNoAgentHoldsAdminWideningIDs is requireNoAgentHoldsAdminWidening for
// permission IDs (UpdateRole's replacement set), each resolved through tx.
func requireNoAgentHoldsAdminWideningIDs(ctx context.Context, tx storage.Storage, role *models.Role, added []uint) error {
	if len(added) == 0 {
		return nil
	}
	perms := make([]*models.Permission, 0, len(added))
	for _, id := range added {
		p, err := tx.GetPermission(ctx, id)
		if err != nil {
			return grantCeilingReadFault("failed to resolve an added permission", err)
		}
		perms = append(perms, p)
	}
	return requireNoAgentHoldsAdminWidening(ctx, tx, role, perms)
}

// countAgentsHoldingRole counts the `agent` identities holding roleID at any
// scope, read through tx. Storage has no "holders of a role" query for machine
// identities, so it reads every machine identity and the roles of each agent;
// the cost is paid only when an edit adds an admin-tier permission.
func countAgentsHoldingRole(ctx context.Context, tx storage.Storage, roleID uint) (int, error) {
	machines, err := tx.ListAllMachineIdentities(ctx)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, m := range machines {
		if m.IdentityType != MachineTypeAgent {
			continue
		}
		roles, err := tx.GetMachineRoles(ctx, m.ID)
		if err != nil {
			return 0, err
		}
		for _, r := range roles {
			if r.ID == roleID {
				n++
				break
			}
		}
	}
	return n, nil
}
