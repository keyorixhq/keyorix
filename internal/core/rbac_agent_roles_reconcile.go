// rbac_agent_roles_reconcile.go — seeds the two built-in agent roles of ADR-061
// Amendment 1 (project_agent, project_agent_static_values) on an install that
// predates them. A first boot gets them from defaultRoles in BootstrapSystem;
// ReconcileRBACPermissions creates only missing PERMISSIONS and grants them to
// roles that already exist, so without this a role added to defaultRoles in a
// later release would never appear on an upgraded database.
package core

import (
	"context"
	"fmt"
	"log"
	"slices"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/identity"
)

// The built-in roles of an `agent` identity (ADR-061 Amendment 1, §2).
const (
	// roleProjectAgent is the normal agent grant: list refs, take leases, no
	// static values.
	roleProjectAgent = "project_agent"
	// roleProjectAgentStaticValues is the explicit release, granted next to
	// roleProjectAgent. It carries secrets.release_to_agent and nothing else.
	roleProjectAgentStaticValues = "project_agent_static_values"
)

// agentRoleNames are the built-in roles seedAgentRoles creates on an upgraded
// install. Their definitions (description, permissions) are the entries of
// defaultRoles, the one source the first-boot seed reads too.
var agentRoleNames = []string{roleProjectAgent, roleProjectAgentStaticValues}

// seedAgentRoles creates each agent role that is missing, with its full
// permission set, in one transaction (role and grants move together: a role
// left empty would read as "already seeded" on the next run). A role that
// exists is left entirely alone, so an operator's changes to it are never
// reverted. have maps permission name to ID; a role whose permission is not in
// it (its creation failed this run) is skipped and retried at the next startup.
// Best-effort: a failure is logged, never fatal to startup. Returns the names
// it created.
func (c *KeyorixCore) seedAgentRoles(ctx context.Context, have map[string]uint) []string {
	var created []string
	for _, rdef := range defaultRoles {
		if !slices.Contains(agentRoleNames, rdef.Name) {
			continue
		}
		made, err := c.seedAgentRole(ctx, rdef, have)
		if err != nil {
			log.Printf("rbac reconcile: seed role %s: %v (retried next startup)", rdef.Name, err)
			continue
		}
		if made {
			created = append(created, rdef.Name)
		}
	}
	return created
}

func (c *KeyorixCore) seedAgentRole(ctx context.Context, rdef bootstrapRoleDef, have map[string]uint) (bool, error) {
	existing, err := c.storage.GetRoleByName(ctx, rdef.Name)
	if err == nil && existing != nil {
		return false, nil
	}
	if err != nil && !storage.IsRoleNotFound(err) {
		return false, fmt.Errorf("read role: %w", err)
	}
	permIDs := make([]uint, 0, len(rdef.Permissions))
	for _, name := range rdef.Permissions {
		id, ok := have[name]
		if !ok {
			return false, fmt.Errorf("permission %s does not exist yet", name)
		}
		permIDs = append(permIDs, id)
	}
	foldedName, err := identity.NewFoldedName(rdef.Name)
	if err != nil {
		return false, fmt.Errorf("normalize role name %s: %w", rdef.Name, err)
	}
	err = c.storage.WithTransaction(ctx, func(tx storage.Storage) error {
		role, err := tx.CreateRole(ctx, foldedName, rdef.Description)
		if err != nil {
			return fmt.Errorf("create role %s: %w", rdef.Name, err)
		}
		if err := seedBuiltinRoleAssignableScope(ctx, tx, role); err != nil {
			return err
		}
		for i, permID := range permIDs {
			if err := tx.AssignPermissionToRole(ctx, role.ID, permID); err != nil {
				return fmt.Errorf("assign %s to role %s: %w", rdef.Permissions[i], rdef.Name, err)
			}
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	return true, nil
}
