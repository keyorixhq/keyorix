// connect_read_gate.go — the connect.read gate of the Keyorix Connect read
// surface (REST GET /connect/connectors and POST /connect/{name}/secret:read, gRPC
// ConnectService ListConnectors and ReadSecret). Both transports call this one
// gate so they decide identically.
//
// A caller passes for a connector when it holds connect.read at the global scope
// (the gate as it was before; the admin bypass counts there exactly as before) OR
// holds connect.read in the project that owns the connector (ADR-082 §D/§E,
// Consequences; decision D-A (b) of FABLE-INFOSEC-AUTHZ-1). The project path:
//
//   - counts only a role that LISTS connect.read, granted at that project (or
//     globally), directly or via a group, or for a machine identity its own
//     MachineIdentityRole rows. The permission bypass of an admin-tier role
//     (project_admin) is NOT a connect.read grant here: a project admin does not
//     gain Connect by default; an administrator grants it with a role that lists
//     connect.read.
//   - covers only connectors with scope: project owned by that project. A
//     platform connector, an unknown name and a disabled Connect are judged by
//     the global check alone, as before, so the answer for "another project's
//     connector" and "no such connector" is the same refusal.
//   - honours a PAT restriction at the connector's project scope (ADR-042), so a
//     PAT restricted to project A can reach project A's connectors and nothing
//     else.
//   - does not widen ConnectRefGrant delegation: a delegated (non-owning) read
//     still needs connect.read covering the connector, which for a caller outside
//     the owning project means the global grant, as before.
package core

import (
	"context"
	"fmt"
	"slices"
)

// permConnectRead is the permission the Connect read surface is gated on (ADR-044).
const permConnectRead = "connect.read"

// ConnectReadAuthority is where a caller holds connect.read for the purpose of
// the Connect read gate. Global is the pre-D-A gate (connect.read at the global
// scope, admin bypass included). Projects lists, sorted, the connector-owning
// projects where the caller holds connect.read through an explicit grant; it is
// only filled when Global is false.
type ConnectReadAuthority struct {
	Global   bool
	Projects []uint
}

// Allowed reports whether the caller may use the Connect read surface at all.
func (a ConnectReadAuthority) Allowed() bool {
	return a.Global || len(a.Projects) > 0
}

// AuthorizeConnectRead is the gate for one connector (ReadSecret). allowed is
// false when the caller holds connect.read neither globally nor in the project
// that owns connectorName. mfaProjectID is that owning project when the caller
// passed through the project path only, so the transport applies the project's
// MFA policy (ADR-037) the same way a project route does; it is 0 for the global
// path, which keeps its pre-D-A behaviour. A lookup failure returns an error and
// never a pass.
func (c *KeyorixCore) AuthorizeConnectRead(ctx context.Context, actorType string, principalID uint, connectorName string) (allowed bool, mfaProjectID uint, err error) {
	global, err := c.AuthorizePrincipal(ctx, actorType, principalID, permConnectRead, Scope{})
	if err != nil {
		return false, 0, err
	}
	if global {
		return true, 0, nil
	}
	projectID, ok := c.connectOwningProject(connectorName)
	if !ok {
		return false, 0, nil
	}
	held, err := c.holdsConnectReadAtProject(ctx, actorType, principalID, projectID)
	if err != nil || !held {
		return false, 0, err
	}
	return true, projectID, nil
}

// ConnectReadAuthorityFor resolves where the caller holds connect.read (the
// ListConnectors gate). The project path is evaluated only for projects that own
// a configured connector, so a caller whose connect.read sits in a project with
// no connector is refused the same way as a caller without it.
func (c *KeyorixCore) ConnectReadAuthorityFor(ctx context.Context, actorType string, principalID uint) (ConnectReadAuthority, error) {
	global, err := c.AuthorizePrincipal(ctx, actorType, principalID, permConnectRead, Scope{})
	if err != nil {
		return ConnectReadAuthority{}, err
	}
	if global {
		return ConnectReadAuthority{Global: true}, nil
	}
	var out ConnectReadAuthority
	for _, projectID := range c.connectOwningProjects() {
		held, err := c.holdsConnectReadAtProject(ctx, actorType, principalID, projectID)
		if err != nil {
			return ConnectReadAuthority{}, err
		}
		if held {
			out.Projects = append(out.Projects, projectID)
		}
	}
	return out, nil
}

// ConnectListableConnectorNames is ConnectReadableConnectorNames (ownership,
// platform permission and delegation, ADR-082 §E) narrowed to the connectors the
// caller's connect.read authority covers, so ListConnectors never names a
// connector the caller's ReadSecret would refuse at the gate (ADR-082 §E's
// discovery rule). With Global authority it is ConnectReadableConnectorNames
// unchanged.
func (c *KeyorixCore) ConnectListableConnectorNames(ctx context.Context, actorType string, principalID uint, authority ConnectReadAuthority) ([]string, error) {
	if !authority.Allowed() {
		return nil, nil
	}
	names, err := c.ConnectReadableConnectorNames(ctx, actorType, principalID)
	if err != nil || authority.Global {
		return names, err
	}
	var out []string
	for _, name := range names {
		if projectID, ok := c.connectOwningProject(name); ok && slices.Contains(authority.Projects, projectID) {
			out = append(out, name)
		}
	}
	return out, nil
}

// connectOwningProject returns the owning project of a configured scope: project
// connector. ok is false for a platform connector, a name that is not configured
// (or has no ownership entry) and a disabled Connect: those are judged by the
// global check alone.
func (c *KeyorixCore) connectOwningProject(connectorName string) (uint, bool) {
	if c.connectManager == nil {
		return 0, false
	}
	if _, configured := c.connectManager.Get(connectorName); !configured {
		return 0, false
	}
	owner, ok := c.connectOwnership[connectorName]
	if !ok || owner.Scope != "project" || owner.ProjectID == 0 {
		return 0, false
	}
	return owner.ProjectID, true
}

// connectOwningProjects lists, sorted and without duplicates, the projects that
// own at least one configured scope: project connector.
func (c *KeyorixCore) connectOwningProjects() []uint {
	if c.connectManager == nil {
		return nil
	}
	var out []uint
	for _, name := range c.connectManager.Names() {
		if projectID, ok := c.connectOwningProject(name); ok && !slices.Contains(out, projectID) {
			out = append(out, projectID)
		}
	}
	slices.Sort(out)
	return out
}

// holdsConnectReadAtProject reports whether the principal holds connect.read at
// the project scope through a role that lists it: the role ids that apply at
// {projectID, 0} (direct and via groups for a user; MachineIdentityRole for a
// machine), checked with RoleSetHasPermission. The admin bypass flag is not
// consulted (see the file comment). A PAT restriction on ctx is applied first. A
// lookup failure is an outage (authorizeLookupFault), never a pass.
func (c *KeyorixCore) holdsConnectReadAtProject(ctx context.Context, actorType string, principalID, projectID uint) (bool, error) {
	scope := Scope{ProjectID: projectID}
	if !patRestrictionFromContext(ctx).Allows(permConnectRead, scope) {
		return false, nil
	}
	var roleIDs []uint
	if actorType == ActorTypeMachine {
		ids, err := c.storage.GetMachineRoleIDsAt(ctx, principalID, scope)
		if err != nil {
			return false, fmt.Errorf("connect.read gate: machine roles at project: %w", authorizeLookupFault(err))
		}
		roleIDs = ids
	} else {
		direct, err := c.storage.GetUserRoleIDsAt(ctx, principalID, scope)
		if err != nil {
			return false, fmt.Errorf("connect.read gate: user roles at project: %w", authorizeLookupFault(err))
		}
		viaGroups, err := c.storage.GetUserGroupRoleIDsAt(ctx, principalID, scope)
		if err != nil {
			return false, fmt.Errorf("connect.read gate: group roles at project: %w", authorizeLookupFault(err))
		}
		roleIDs = dedupeUints(append(direct, viaGroups...))
	}
	if len(roleIDs) == 0 {
		return false, nil
	}
	held, err := c.storage.RoleSetHasPermission(ctx, roleIDs, permConnectRead)
	if err != nil {
		return false, fmt.Errorf("connect.read gate: role permissions: %w", authorizeLookupFault(err))
	}
	return held, nil
}
