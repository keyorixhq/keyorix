package core

import (
	"context"
	"errors"
	"fmt"
	"log"
	"slices"
	"time"

	"github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/i18n"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// RoleWithPermissions embeds a Role and includes its assigned permissions.
type RoleWithPermissions struct {
	models.Role
	Permissions []*models.Permission `json:"permissions"`
}

// UserRoleAssignment holds a user's identity alongside their assigned roles.
type UserRoleAssignment struct {
	UserID   uint           `json:"user_id"`
	Username string         `json:"username"`
	Email    string         `json:"email"`
	Roles    []*models.Role `json:"roles"`
}

// ListPermissions returns all permissions.
func (c *KeyorixCore) ListPermissions(ctx context.Context) ([]*models.Permission, error) {
	permissions, err := c.storage.ListPermissions(ctx)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", i18n.T("ErrorRetrievalFailed", nil), err)
	}
	return permissions, nil
}

// GetRoleWithPermissions returns a role and its assigned permissions.
func (c *KeyorixCore) GetRoleWithPermissions(ctx context.Context, roleID uint) (*models.Role, []*models.Permission, error) {
	role, err := c.storage.GetRole(ctx, roleID)
	if err != nil {
		return nil, nil, err
	}
	perms, err := c.storage.GetRolePermissions(ctx, roleID)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", i18n.T("ErrorRetrievalFailed", nil), err)
	}
	return role, perms, nil
}

// AssignPermissionToRole verifies both exist, requires the actor already hold the
// permission being bundled, assigns it, and records an RBAC audit event. actorID is
// the acting principal (0 = none).
//
// #169: CreateRole/UpdateRole are gated only by the narrower "roles.write" — without
// this check, a roles.write holder could bundle an arbitrary admin-tier permission
// (system.write, roles.assign, users.impersonate, ...) into a role's DEFINITION with
// zero check that they hold it themselves, then have that role granted to them
// through any ordinary (non-admin) grant path — bypassing every admin-rank-ceiling
// check on the GRANT step (#93/#107/#141/#147/#161/#165 and friends), since none of
// those fixes touch role-definition time. Roles are global catalog objects (not
// project/environment-scoped), so the actor must hold the permission at GLOBAL scope
// — matching how roles.write itself is gated (RequirePermission always resolves to
// ScopeGlobal). c.Authorize already includes the admin-role bypass, so a genuine
// global admin is unaffected.
//
// #1500: mutating a built-in role's permission set stays PERMITTED here, on
// purpose. ADR-044's "Alternatives considered" already rejected making RBAC
// permission changes converge/refuse against operator intent — the same
// reasoning applies to bundling a permission into a built-in role directly:
// operators must retain authority to widen (or narrow, see
// RemovePermissionFromRole below) a built-in role's grants. Do NOT add an
// IsBuiltinRole guard here — that would be exactly the "fix" ADR-044 already
// considered and declined. What changes is visibility: the audit event and
// log warning below let an operator/reviewer SEE that a built-in role's
// authorization baseline moved, without blocking the move.
//
// #1545: actorIsMachine distinguishes a machine-credential-authenticated caller
// (UserID==0 by construction, ADR-030) from the true "no authenticated principal"
// case the actorID==0 exemption below was written for (system/background callers
// like ReconcileRBACPermissions). Both present as actorID==0; only the latter is
// exempt. A machine identity holding nothing but roles.write reached this
// unguarded — server/http/handlers/rbac.go's AssignPermissionToRole handler
// passes userCtx.UserID directly, unlike CreateRole/UpdateRole which already
// pre-authorize every permission via Authorize(ctx, userCtx.UserID, ...) before
// ever reaching here (and so already denied a machine actor there — Authorize
// has no user ID 0 to find roles for). actorID==0 with actorIsMachine==true now
// falls into the check below, which correctly fails closed the same way.
func (c *KeyorixCore) AssignPermissionToRole(ctx context.Context, actorID, roleID, permissionID uint, actorIsMachine bool) error {
	if err := c.requireActorActive(ctx, humanActorID(actorID, actorIsMachine)); err != nil { // #4159
		return err
	}
	// #4161: the route gate (roles.read for the /roles group, roles.write for the
	// grant) is decided here as well; the self-permission rule below stays. The
	// system pseudo-actor (actorID 0, not a machine: ReconcileRBACPermissions and
	// the alerts.write reconcile) is exempt from both, as before.
	if err := c.requireScopedGates(ctx, actorID, scopedGate{permRolesRead, Scope{}}, scopedGate{permRolesWrite, Scope{}}); err != nil {
		return err
	}
	role, err := c.storage.GetRole(ctx, roleID)
	if err != nil {
		return fmt.Errorf("%s: %w", i18n.T("ErrorRoleNotFound", nil), err)
	}
	perm, err := c.storage.GetPermission(ctx, permissionID)
	if err != nil {
		return fmt.Errorf("%s: %w", i18n.T("ErrorNotFound", nil), err)
	}
	// actorID 0 is the established "system" pseudo-actor used by startup/background
	// processes that are never attacker-reachable (e.g. ReconcileRBACPermissions's
	// additive, non-clobbering, once-per-boot top-up of newly-added canonical
	// permissions — #293). Those callers have no role of their own to hold the
	// permission being bundled, so the #169 self-permission check only applies to a
	// real (non-zero) actor OR a machine-credential-authenticated one (#1545).
	if actorID != 0 || actorIsMachine {
		// #1545 sibling gap (Part 2 regression audit, 2026-09-04): c.Authorize
		// is the USER-only lookup (GetUserRoleIDsAt); for a machine caller
		// actorID is always 0 (ADR-030, no UserID), so this call could never
		// succeed for ANY machine actor -- even one that genuinely holds the
		// permission via its own machine role. Use AuthorizePrincipal (the
		// actor-aware primitive every other machine-auth path in this
		// codebase uses) instead, resolving the machine's real principal ID
		// from WithSelfMachineGranter the same way requireGranterHoldsRolePermissions
		// does -- fail closed if the caller (a /system proxy relay, or any
		// direct caller that forgot to tag ctx) never tagged itself as the
		// self-acting machine granter.
		if actorIsMachine {
			granterID, tagged := selfMachineGranterFromContext(ctx)
			if !tagged {
				return fmt.Errorf("cannot assign permission %q to a role: %w", perm.Name, ErrActorLacksPermission)
			}
			if ok, aerr := c.AuthorizePrincipal(ctx, ActorTypeMachine, granterID, perm.Name, Scope{}); aerr != nil {
				return fmt.Errorf("failed to resolve actor authority: %w", aerr)
			} else if !ok {
				return fmt.Errorf("cannot assign permission %q to a role: %w", perm.Name, ErrActorLacksPermission)
			}
		} else if ok, aerr := c.Authorize(ctx, actorID, perm.Name, Scope{}); aerr != nil {
			return fmt.Errorf("failed to resolve actor authority: %w", aerr)
		} else if !ok {
			return fmt.Errorf("cannot assign permission %q to a role: %w", perm.Name, ErrActorLacksPermission)
		}
	}
	builtinTarget := IsBuiltinRole(role.Name)
	// AUDIT-TX-2: the grant and its permission.assigned row commit together.
	if err := txConflictFault(c.withAuditedMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
		// #5811: an admin-tier permission never reaches a role an agent holds.
		// The role row lock serializes this with an agent grant of the role.
		if _, err := tx.LockRoleForUpdate(ctx, roleID); err != nil {
			return err
		}
		if err := requireNoAgentHoldsAdminWidening(ctx, tx, role, []*models.Permission{perm}); err != nil {
			return err
		}
		// ADR-139: the actor's liveness again, on its locked row (actorActiveFence).
		if err := requireActorActiveInTx(ctx, tx, humanActorID(actorID, actorIsMachine)); err != nil {
			return err
		}
		if err := tx.AssignPermissionToRole(ctx, roleID, permissionID); err != nil {
			if errors.Is(err, storage.ErrDuplicateRolePermission) {
				// Still matches storage.ErrDuplicateRolePermission (the handler maps it
				// to 409 Conflict by errors.Is, not a generic 500); the readable
				// message names the role and permission.
				return storage.Typed(storage.ErrDuplicateRolePermission,
					fmt.Sprintf("role %q already has permission %q", role.Name, perm.Name), err)
			}
			return fmt.Errorf("%s: %w", i18n.T("ErrorStorageFailed", nil), err)
		}
		c.logPermissionAssignedOn(ctx, tgt, actorID, roleID, permissionID, builtinTarget)
		return nil
	})); err != nil {
		return err
	}
	if builtinTarget {
		log.Printf("SECURITY: permission %q (id %d) added to built-in role %q (id %d) by actor %d — permitted by design (ADR-044); operator authority over a built-in role's permission set is deliberate, not a bug",
			perm.Name, permissionID, role.Name, roleID, actorID)
	}
	return nil
}

// RemovePermissionFromRole verifies the role exists, removes the permission, and
// records an RBAC audit event. actorID is the acting principal (0 = none).
//
// #1500: mutating a built-in role's permission set stays PERMITTED here, on
// purpose — see the identical note on AssignPermissionToRole above. Removing a
// permission from a built-in role must not be refused; only made visible.
func (c *KeyorixCore) RemovePermissionFromRole(ctx context.Context, actorID, roleID, permissionID uint) error {
	role, err := c.storage.GetRole(ctx, roleID)
	if err != nil {
		return fmt.Errorf("%s: %w", i18n.T("ErrorRoleNotFound", nil), err)
	}
	builtinTarget := IsBuiltinRole(role.Name)
	// A revocation: never blocked by the audit log, but its row is owed (AUDIT-TX-3).
	if err := c.withOwedAuditMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
		if err := tx.RemovePermissionFromRole(ctx, roleID, permissionID); err != nil {
			return fmt.Errorf("%s: %w", i18n.T("ErrorStorageFailed", nil), err)
		}
		c.logPermissionRemovedOn(ctx, tgt, actorID, roleID, permissionID, builtinTarget)
		return nil
	}); err != nil {
		return err
	}
	if builtinTarget {
		// A best-effort name lookup purely for the log line's readability — unlike
		// AssignPermissionToRole, the permission is never otherwise fetched on this
		// path, so this query only runs in the (rare) built-in-target case rather
		// than on every call.
		permName := fmt.Sprintf("id %d", permissionID)
		if perm, perr := c.storage.GetPermission(ctx, permissionID); perr == nil {
			permName = fmt.Sprintf("%q (id %d)", perm.Name, permissionID)
		}
		log.Printf("SECURITY: permission %s removed from built-in role %q (id %d) by actor %d — permitted by design (ADR-044); operator authority over a built-in role's permission set is deliberate, not a bug",
			permName, role.Name, roleID, actorID)
	}
	return nil
}

// GetGroupRoles returns all roles assigned to a group.
func (c *KeyorixCore) GetGroupRoles(ctx context.Context, groupID uint) ([]*models.Role, error) {
	roles, err := c.storage.GetGroupRoles(ctx, groupID)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", i18n.T("ErrorRetrievalFailed", nil), err)
	}
	return roles, nil
}

// GetGroupRoleGrants returns a group's roles each with its time-bound expiry
// (nil = permanent), so the API can surface remaining time on a just-in-time grant.
func (c *KeyorixCore) GetGroupRoleGrants(ctx context.Context, groupID uint) ([]*storage.GroupRoleGrant, error) {
	grants, err := c.storage.GetGroupRoleGrants(ctx, groupID)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", i18n.T("ErrorRetrievalFailed", nil), err)
	}
	return grants, nil
}

// AssignRoleToGroup verifies both exist, applies the escalation-by-proxy ceiling
// (requireGranterHoldsRolePermissions — granting a group a role inherits to every
// member, so it is gated exactly like a direct user grant, and by the role's real
// bundled permissions rather than only its name), then assigns the role at scope
// and records an RBAC audit event. actorID is the acting principal (0 = none, the
// trusted system pseudo-actor); actorIsMachine distinguishes a machine-credential
// caller (also actorID==0) from that true unauthenticated case.
func (c *KeyorixCore) AssignRoleToGroup(ctx context.Context, actorID, groupID, roleID uint, scope Scope, actorIsMachine bool) error {
	if err := c.requireActorActive(ctx, humanActorID(actorID, actorIsMachine)); err != nil { // #4159
		return err
	}
	// #4161: the route gate is decided here as well. Groups are install-wide
	// objects, so the transports gate every group mutation at the GLOBAL scope
	// (users.read for the /groups group, roles.assign for a role grant); the
	// granter ceiling below (roles.assign and the role's permissions AT scope)
	// stays on top of it.
	if err := c.requireScopedGates(ctx, actorID, scopedGate{permUsersRead, Scope{}}, scopedGate{permRolesAssign, Scope{}}); err != nil {
		return err
	}
	// Early refusal only, kept for the error order (not-found before the ceiling):
	// the check that decides runs in the write transaction (grantGroupRoleAudited).
	if err := requireGroupLiveOn(ctx, c.storage, groupID); err != nil {
		return err
	}
	if _, err := c.storage.GetRole(ctx, roleID); err != nil {
		return fmt.Errorf("%s: %w", i18n.T("ErrorRoleNotFound", nil), err)
	}
	if err := c.requireGranterHoldsRolePermissions(ctx, actorID, roleID, scope, actorIsMachine); err != nil {
		return err
	}
	// #1646: see AssignUserRole's identical WithNamedLock use.
	// #1780: the group key alone does not serialize against a concurrent DIRECT
	// grant to one of this group's members — see withGroupMemberSoDLocks.
	return c.storage.WithNamedLock(ctx, sodGrantLockKey("group", groupID), func(ctx context.Context) error {
		write := func(ctx context.Context, fence txFence) error {
			return c.grantGroupRoleAudited(ctx, chainTxFences(fence, actorActiveFence(humanActorID(actorID, actorIsMachine))), actorID, groupID, roleID, scope, nil)
		}
		policies, adding, needed, err := c.groupGrantSoDContext(ctx, roleID)
		if err != nil {
			return err
		}
		if !needed {
			return write(ctx, sodGroupKeyFence(groupID))
		}
		return c.withGroupMemberSoDLocks(ctx, groupID, func(ctx context.Context, members []*models.User) error {
			if err := c.requireGroupGrantNoSoDViolation(ctx, members, policies, adding); err != nil {
				return err
			}
			return write(ctx, chainTxFences(sodGroupKeyFence(groupID), sodGroupGrantFence(groupID, roleID)))
		})
	})
}

// RemoveRoleFromGroup verifies the group exists then removes the role at scope
// and records an RBAC audit event. actorID is the acting principal (0 = none). It
// refuses to remove the install's last global-admin-conferring group grant (#107;
// see guardLastGlobalAdminGroupRole), OR a project's last roles.assign-conferring
// group grant (FIX-2; see guardLastProjectAdminGroupRole) — a group losing its
// project-admin-conferring role is the third way (alongside group deletion and
// membership removal, both already guarded — guardLastProjectAdminGroupDelete/
// guardLastProjectAdminGroupMembership) a group can stop conferring project-admin
// authority, and had no guard at all.
//
// SESSION-AT #2352: two bugs fixed here. (1) The global-scope branch ran
// guardLastGlobalAdminGroupRole with no lock at all — two concurrent global-scope
// removals of two DIFFERENT groups' admin-conferring roles could each observe
// "another admin survives" before either commits. (2) The project-scope branch
// DID take projectAdminGuardLockKey, but only around the guard CHECK — the lock
// was released before the actual storage.RemoveRoleFromGroup write below ran, so
// the guard's read and the write were not actually serialized against each
// other across replicas; a second caller could acquire the lock, re-check, see
// the first caller's grant still present (not yet committed), pass, release,
// and both writes land. Both branches now hold their lock across the guard AND
// the write, matching RemoveUserRole's identical project-scope fix (FIX-2,
// rbac_management.go) and its own regression test
// (TestConcurrency_RemoveUserRole_ProjectScope_ExactlyOneOfTwoAdminsRemoved).
func (c *KeyorixCore) RemoveRoleFromGroup(ctx context.Context, actorID, groupID, roleID uint, scope Scope) error {
	if _, err := c.storage.GetGroup(ctx, groupID); err != nil {
		return fmt.Errorf("group not found: %w", err)
	}
	var settle func() // appends the owed row; called after the guard lock is released
	err := c.withGroupRoleRemovalGuards(ctx, groupID, roleID, scope, func(ctx context.Context, fence txFence) error {
		var merr error
		settle, merr = c.runOwedAuditMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
			if err := fence(ctx, tx); err != nil {
				return err
			}
			return c.removeGroupRoleWriteOn(ctx, tx, tgt, actorID, groupID, roleID, scope)
		})
		return merr
	})
	// settle is set only once the removal has committed; the lock is released.
	if settle != nil {
		settle()
	}
	return err
}

// withGroupRoleRemovalGuards runs write under exactly the named lock and
// last-admin guard a group-role removal at this scope requires — hoisted out of
// RemoveRoleFromGroup for the same reason as withUserRoleRemovalGuards: the
// access-review revoke transaction performs the same removal through a
// transaction-scoped handle and must reuse this decision rather than restate it
// (#2676).
//
// write must run the fence it is handed as the first statement of its write
// transaction (NAMEDLOCK-OVERLAP-2, txFence): at the global scope it row-locks
// every global admin-tier grant, at project scope it takes the project's
// projectAdminGuardLockKey with LockNamedKeyInTx, and then it re-runs the same
// guard through tx.
func (c *KeyorixCore) withGroupRoleRemovalGuards(ctx context.Context, groupID, roleID uint, scope Scope, write func(ctx context.Context, fence txFence) error) error {
	switch {
	case scope.ProjectID == 0 && scope.EnvironmentID == 0:
		return c.storage.WithNamedLock(ctx, lastAdminGuardLockKey, func(ctx context.Context) error {
			if err := c.guardLastGlobalAdminGroupRole(ctx, groupID, roleID, scope); err != nil {
				return err
			}
			return write(ctx, func(ctx context.Context, tx storage.Storage) error {
				if err := lockGlobalAdminGrantsOn(ctx, tx); err != nil {
					return err
				}
				return guardLastGlobalAdminGroupRoleOn(ctx, tx, groupID, roleID, scope)
			})
		})
	case scope.ProjectID != 0 && scope.EnvironmentID == 0:
		return c.storage.WithNamedLock(ctx, projectAdminGuardLockKey(scope.ProjectID), func(ctx context.Context) error {
			if err := c.guardLastProjectAdminGroupRole(ctx, groupID, roleID, scope.ProjectID); err != nil {
				return err
			}
			return write(ctx, func(ctx context.Context, tx storage.Storage) error {
				if err := lockNamedKeysInTxOn(ctx, tx, projectAdminGuardLockKey(scope.ProjectID)); err != nil {
					return err
				}
				return guardLastProjectAdminGroupRoleOn(ctx, tx, groupID, roleID, scope.ProjectID)
			})
		})
	default:
		// Environment-scoped: neither guard applies (both early-return for a
		// non-matching scope) — a project's roles.assign authority is never
		// carried by an environment-scoped grant, so removing one can't be the
		// last route to it.
		return write(ctx, noTxFence)
	}
}

// removeGroupRoleWriteOn is the group-role removal's persistent effect through
// an explicit storage handle and audit target — the group counterpart of
// removeUserRoleWriteOn. No cache eviction to exclude: a group-role removal
// never evicted the auth cache (its members' effective permissions are resolved
// per request through core.Authorize, not cached in the token entry).
func (c *KeyorixCore) removeGroupRoleWriteOn(ctx context.Context, st storage.Storage, tgt auditTarget, actorID, groupID, roleID uint, scope Scope) error {
	if err := st.RemoveRoleFromGroup(ctx, groupID, roleID, scope); err != nil {
		return fmt.Errorf("%s: %w", i18n.T("ErrorStorageFailed", nil), err)
	}
	c.LogGroupRoleRemovedOn(ctx, tgt, actorID, groupID, roleID, scope)
	return nil
}

// ListRolesWithPermissions returns all roles with their permission sets.
func (c *KeyorixCore) ListRolesWithPermissions(ctx context.Context) ([]*RoleWithPermissions, error) {
	roles, err := c.storage.ListRoles(ctx)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", i18n.T("ErrorRetrievalFailed", nil), err)
	}
	result := make([]*RoleWithPermissions, 0, len(roles))
	for _, role := range roles {
		perms, err := c.storage.GetRolePermissions(ctx, role.ID)
		if err != nil {
			perms = []*models.Permission{}
		}
		result = append(result, &RoleWithPermissions{
			Role:        *role,
			Permissions: perms,
		})
	}
	return result, nil
}

// GetUserRoleAssignment returns a user's identity and assigned roles.
func (c *KeyorixCore) GetUserRoleAssignment(ctx context.Context, userID uint) (*UserRoleAssignment, error) {
	user, err := c.storage.GetUser(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", i18n.T("ErrorUserNotFound", nil), err)
	}
	roles, err := c.storage.GetUserRoles(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", i18n.T("ErrorRetrievalFailed", nil), err)
	}
	return &UserRoleAssignment{
		UserID:   user.ID,
		Username: user.Username,
		Email:    user.Email,
		Roles:    roles,
	}, nil
}

// GetUserRolesByID returns the roles assigned to the given user ID.
func (c *KeyorixCore) GetUserRolesByID(ctx context.Context, userID uint) ([]*models.Role, error) {
	roles, err := c.storage.GetUserRoles(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", i18n.T("ErrorRetrievalFailed", nil), err)
	}
	return roles, nil
}

// GetUserPermissionsByID returns a user's effective permission set — the
// de-duplicated union of permissions across every DIRECT role assigned to the
// user AND every role inherited via group membership, mirroring how Authorize
// resolves scopedRoleIDs (authz.go) before any live permission check. This is
// the "what can this user do" view for dashboards and access reviews (#375); a
// permission held only via a group role must be visible here — omitting it let
// a malicious insider "hide" real, group-derived access from a recertification
// reviewer even though Authorize() would grant it on every live request. Empty
// for an unknown user.
func (c *KeyorixCore) GetUserPermissionsByID(ctx context.Context, userID uint) ([]*storage.Permission, error) {
	direct, err := c.storage.GetUserPermissions(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", i18n.T("ErrorRetrievalFailed", nil), err)
	}
	viaGroups, err := c.storage.GetUserGroupPermissions(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", i18n.T("ErrorRetrievalFailed", nil), err)
	}
	seen := make(map[uint]struct{}, len(direct)+len(viaGroups))
	perms := make([]*storage.Permission, 0, len(direct)+len(viaGroups))
	for _, list := range [][]*storage.Permission{direct, viaGroups} {
		for _, p := range list {
			if _, ok := seen[p.ID]; ok {
				continue
			}
			seen[p.ID] = struct{}{}
			perms = append(perms, p)
		}
	}
	return perms, nil
}

// SetUserRoles does a full replacement of the roles assigned to a user at the
// given scope. Only assignments at exactly that scope are considered: roles
// present there but not in roleIDs are removed; roles in roleIDs not already
// assigned there are added. Assignments at other scopes are left untouched.
// actorIsMachine distinguishes a machine-credential-authenticated caller (also
// actorID==0) from the true actorID==0 system pseudo-actor.
//
// A replacement that removes and adds is a mixed request (role_set_replace.go,
// INV-CORE-mixed-request-split, #3488): the removals commit first in one
// transaction, their rows owed, then the additions in one fail-closed transaction.
// If the additions fail after removals committed, the error is a
// *PartialMutationError saying which roles were removed and which were not added.
// Each part is all or nothing: the call never leaves a role set that is neither
// the old one, the old one minus the removals, nor the new one.
func (c *KeyorixCore) SetUserRoles(ctx context.Context, actorID, userID uint, roleIDs []uint, scope Scope, actorIsMachine bool) error {
	if err := c.requireActorActive(ctx, humanActorID(actorID, actorIsMachine)); err != nil { // #4159
		return err
	}
	// The route's GLOBAL gate (users.read for the /users group and roles.assign,
	// PUT /users/{id}/roles) is deliberately NOT decided here (#4161): core's own
	// rule is the finer per-scope granter ceiling inside replaceUserRoleSet
	// (roles.assign and every granted role's permissions AT the target scope, the
	// self-replacement rules, the two-commit retry semantics its tests pin), and the
	// router's global gate is a transport policy on top of it. The differential
	// classifies user.roles.set coreGateExcluded (server/authzdiff).
	// The target must exist (OCT-2 P03): replaceUserRoleSet checks it, after the
	// ceiling, for every role-set replacement.
	return c.replaceUserRoleSet(ctx, roleSetReplace{
		actorID: actorID, userID: userID, scope: scope, actorIsMachine: actorIsMachine, want: roleIDs,
	})
}

// sodGrantLockKey is the WithNamedLock key for every role-grant path guarded by the
// #419 separation-of-duties preventive check (#1646): scoped per (principalType,
// principalID) so two concurrent grants to the SAME principal serialize against
// each other -- the shape a toxic-combination SoD violation requires -- without
// unrelated principals' grants contending on the same lock.
func sodGrantLockKey(principalType string, principalID uint) string {
	return fmt.Sprintf("sod-grant:%s:%d", principalType, principalID)
}

// withGroupMemberSoDLocks lists groupID's current members, then acquires each
// active member's sodGrantLockKey("user", ...) lock — sorted ascending by
// ID — before invoking fn with that exact membership snapshot.
//
// #1780: AssignRoleToGroup/AssignGroupRoleWithExpiry already hold
// sodGrantLockKey("group", groupID), which serializes two concurrent grants
// to the SAME group against each other — but requireGroupGrantNoSoDViolation
// evaluates each MEMBER's held-permission set, a different resource the group
// key does not cover. A concurrent DIRECT grant to one of those members
// (AssignUserRole, locked on sodGrantLockKey("user", memberID)) can read that
// member's pre-grant state as clean and commit while this call's own
// check-then-write is still in flight, reproducing the exact cross-replica
// SoD bypass #1646 closed for two direct grants. Taking each member's lock
// for the duration of this call closes it the same way, without widening the
// lock to unrelated principals the way a single coarse SoD-wide key would.
//
// fn MUST use the membership snapshot passed to it for its own SoD check
// (requireGroupGrantNoSoDViolation takes it as a parameter for exactly this
// reason) rather than re-listing membership — a second listing could observe
// a member added after this snapshot was taken and lock set acquired, which
// would then be checked without its own lock held. (The write transaction's
// sodGroupGrantFence does re-list, safely: it holds the group key a join's
// transaction also takes, and row-locks each member before checking it.)
//
// Sorting ascending is the deadlock-avoidance discipline: any two call chains
// that need to lock an overlapping set of member/user keys — two
// group-role grants to different groups sharing a member, in particular —
// always acquire them in the same relative order this way, so one chain can
// only ever block waiting for the other to finish, never form a cycle.
func (c *KeyorixCore) withGroupMemberSoDLocks(ctx context.Context, groupID uint, fn func(ctx context.Context, members []*models.User) error) error {
	members, err := c.storage.ListGroupMembers(ctx, groupID)
	if err != nil {
		return fmt.Errorf("failed to list group members: %w", err)
	}
	ids := make([]uint, 0, len(members))
	for _, m := range members {
		if m.IsActive {
			ids = append(ids, m.ID)
		}
	}
	slices.Sort(ids)
	return c.withOrderedUserSoDLocks(ctx, ids, func(ctx context.Context) error {
		return fn(ctx, members)
	})
}

// withOrderedUserSoDLocks acquires sodGrantLockKey("user", id) for each id in
// ids IN ORDER, nesting WithNamedLock calls one per key. ids MUST already be
// sorted ascending (see withGroupMemberSoDLocks) — this function does not sort
// them itself, since a caller locking a single already-known ID (none exist
// today, but a future one might) has no list to sort. WithNamedLock's own
// per-call-chain connection reuse (internal/storage/store/local_named_lock.go)
// means nesting N distinct keys this way costs exactly one pooled connection,
// not one per key, on the Postgres path.
func (c *KeyorixCore) withOrderedUserSoDLocks(ctx context.Context, ids []uint, fn func(ctx context.Context) error) error {
	if len(ids) == 0 {
		return fn(ctx)
	}
	return c.storage.WithNamedLock(ctx, sodGrantLockKey("user", ids[0]), func(ctx context.Context) error {
		return c.withOrderedUserSoDLocks(ctx, ids[1:], fn)
	})
}

// AssignUserRole assigns a role to a user at the given scope and records an RBAC
// audit event. actorID is the acting principal (0 when unauthenticated, e.g. a
// local CLI invocation). This is the audited choke point all role-assignment
// paths funnel through. See requireGranterHoldsRolePermissions for the
// admin-rank-ceiling check on the grant (#93/#107/#141), and requireNoSoDViolation
// (sod.go) for the separation-of-duties preventive gate (#419).
//
// actorIsMachine distinguishes a machine-credential-authenticated caller
// (also actorID==0, per server/middleware/auth.go) from the true actorID==0
// "system" pseudo-actor -- see requireGranterHoldsRolePermissions's doc
// comment. Every caller of this permanent-grant path is reachable by a
// general machine identity the same way #1545 found for AssignPermissionToRole
// (AddProjectMember/SetProjectMemberRole, the AssignRole gRPC/HTTP endpoints);
// this closes that sibling instance by threading the real value through
// instead of hardcoding false.
func (c *KeyorixCore) AssignUserRole(ctx context.Context, actorID, userID, roleID uint, scope Scope, actorIsMachine bool) error {
	if err := c.requireActorActive(ctx, humanActorID(actorID, actorIsMachine)); err != nil { // #4159
		return err
	}
	if err := c.requireGrantTargetUser(ctx, actorID, userID, roleID, scope, actorIsMachine); err != nil {
		return err
	}
	return c.assignUserRole(ctx, grantTargetExistsFence(userID), actorID, userID, roleID, scope, actorIsMachine)
}

// requireGrantTargetUser refuses a direct role grant to a user id that does not exist:
// user_roles has no foreign key, so the grant used to commit, with its role.assigned
// audit row, for nobody (and for whoever is later created under that id). The granter
// ceiling is judged first, as addProjectMember does (OWNERSHIP-ORACLE-1): an actor who
// may not grant the role gets the ceiling refusal for every target, so the refusal never
// says which user ids exist. A fault reading the target is ErrStorageReadUnavailable
// (retry), never "user not found". assignUserRole judges the ceiling again.
func (c *KeyorixCore) requireGrantTargetUser(ctx context.Context, actorID, userID, roleID uint, scope Scope, actorIsMachine bool) error {
	if err := c.requireGranterHoldsRolePermissions(ctx, actorID, roleID, scope, actorIsMachine); err != nil {
		return err
	}
	return c.requireGrantTargetExists(ctx, userID)
}

// requireGrantTargetExists is the existence half of requireGrantTargetUser, for a caller
// that calls requireGranterHoldsRolePermissions itself (AssignUserRoleWithExpiry: the
// grant-primitive gate table pins that direct call before the write).
func (c *KeyorixCore) requireGrantTargetExists(ctx context.Context, userID uint) error {
	if _, err := c.storage.GetUser(ctx, userID); err != nil {
		if fault := ReadFault(err); fault != nil {
			return fault
		}
		// Storage's own not-found: its translated text and storage.ErrUserNotFound.
		return err
	}
	return nil
}

// grantTargetExistsFence is requireGrantTargetExists again inside the grant's
// transaction (NOV-3 P03): it row-locks the target user (LockUserForUpdate) and
// refuses with the same user-not-found refusal when there is no live row. The
// check before the transaction keeps the refusal order (ceiling first,
// OWNERSHIP-ORACLE-1); this one closes the window after it. DeleteUser locks the
// same row and soft-deletes it in its own transaction, so a delete that commits
// between the early check and the grant is seen here and the grant writes
// nothing, where sodUserGrantFence's lockUserRowsOn skips the missing row and
// the grant used to commit for a deleted user. Runs before sodUserGrantFence;
// both lock the same row, so the lock order (user rows) is unchanged.
func grantTargetExistsFence(userID uint) txFence {
	return func(ctx context.Context, tx storage.Storage) error {
		if _, err := tx.LockUserForUpdate(ctx, userID); err != nil {
			if fault := ReadFault(err); fault != nil {
				return fault
			}
			return err
		}
		return nil
	}
}

// assignUserRole is AssignUserRole with a caller fence run first in the grant's
// transaction, before its own separation-of-duties fence (txFence): a
// membership activation passes membershipActiveFence.
func (c *KeyorixCore) assignUserRole(ctx context.Context, first txFence, actorID, userID, roleID uint, scope Scope, actorIsMachine bool) error {
	if err := c.requireGranterHoldsRolePermissions(ctx, actorID, roleID, scope, actorIsMachine); err != nil {
		return err
	}
	// #1646: the check-then-write below must be serialized across every replica of
	// an HA deployment, not just within this process — sodGrantMu (an in-process
	// sync.Mutex) alone let two independent replicas each pass a stale pre-grant
	// SoD check and both write, live-reproduced. WithNamedLock's Postgres advisory
	// lock, keyed per target principal, closes that; see its doc comment in
	// internal/core/storage/interface.go.
	return c.storage.WithNamedLock(ctx, sodGrantLockKey("user", userID), func(ctx context.Context) error {
		if err := c.requireNoSoDViolation(ctx, userID, roleID); err != nil {
			return err
		}
		return c.grantUserRoleAudited(ctx, chainTxFences(first, sodUserGrantFence(userID, []uint{roleID}, Scope{}), actorActiveFence(humanActorID(actorID, actorIsMachine))), actorID, userID, roleID, scope, nil, false)
	})
}

// assignUserRoleSystemGrant performs the same audited grant as AssignUserRole but
// deliberately SKIPS the #93/#107/#141 grant-ceiling check. Use it ONLY where the
// authorization root for the grant is not the acting principal's own
// roles.assign-derived authority, but an independently validated, admin-
// configured trust mapping — today that is exactly one caller: SSO group-role
// reconciliation (sso.go), where an install admin (not the logging-in user)
// decided which IdP groups map to which roles ahead of time, and the login itself
// was verified against the IdP's signed id_token. Requiring the logging-in user to
// already hold the very role they're being auto-provisioned would defeat the
// feature's whole purpose — this mirrors the actorID-0 "system pseudo-actor"
// bypass AssignPermissionToRole uses for #169, but keyed on the call site instead
// of the actor ID, since SSO reconciliation attributes the grant to the real
// logging-in user (actorID = userID) for audit purposes, not to actor 0.
// actorID is still recorded as the audit actor. Never call this from a path
// reachable by an ordinary authenticated request exercising roles.assign — that
// path must go through AssignUserRole so the ceiling check applies.
//
// #419: the separation-of-duties preventive gate (requireNoSoDViolation) IS
// still applied here, unlike the ceiling check above — this is a distinct
// concern (whether the grant creates a toxic-permission overlap, not whether the
// granter's own authority covers it) and its only caller, reconcileSSOGroups
// (sso.go), already treats any error from this call as "role not added, sync the
// rest, retry next login" rather than failing the login — so blocking here is
// safe and closes an SSO-group-mapping-driven instance of the same #419 gap
// (IdP group membership can change on every login, which is at least as fast a
// grant/revoke cycle as an explicit JIT grant).
func (c *KeyorixCore) assignUserRoleSystemGrant(ctx context.Context, actorID, userID, roleID uint, scope Scope) error {
	// #1646: see AssignUserRole's identical WithNamedLock use.
	return c.storage.WithNamedLock(ctx, sodGrantLockKey("user", userID), func(ctx context.Context) error {
		if err := c.requireNoSoDViolation(ctx, userID, roleID); err != nil {
			return err
		}
		return c.grantUserRoleAudited(ctx, sodUserGrantFence(userID, []uint{roleID}, Scope{}), actorID, userID, roleID, scope, nil, false)
	})
}

// grantBaselineRoleBackfill grants roleID to userID at global scope on behalf
// of the startup baseline-role reconcile (ReconcileUserBaselineRoles,
// user_baseline_role_reconcile.go), recording the grant via
// LogRoleAssignedBackfill rather than LogRoleAssigned. Like
// assignUserRoleSystemGrant, it deliberately skips the roles.assign ceiling
// check AssignUserRole applies to an authenticated caller — the authorization
// root here is not any acting principal's own roles.assign-derived authority,
// it is the install's own fixed baseline-role definition (ADR-021), the same
// as bootstrap's own unchecked grant of system_viewer to the first user. The
// #419 separation-of-duties check still applies: if system_viewer somehow
// conflicts with a role the user already holds under an install's own SoD
// policy, the grant is skipped (logged, not fatal) rather than forced through.
func (c *KeyorixCore) grantBaselineRoleBackfill(ctx context.Context, userID, roleID uint) error {
	return c.storage.WithNamedLock(ctx, sodGrantLockKey("user", userID), func(ctx context.Context) error {
		if err := c.requireNoSoDViolation(ctx, userID, roleID); err != nil {
			return err
		}
		return c.grantUserRoleAudited(ctx, sodUserGrantFence(userID, []uint{roleID}, Scope{}), 0, userID, roleID, Scope{}, nil, true)
	})
}

// grantUserRoleAudited writes a user role grant (permanent, or time-bound when
// expiresAt is set) and its role.assigned audit row in ONE transaction
// (AUDIT-TX-2, mutation_audit_tx.go): the grant never commits without its row.
// Every direct user grant funnels through here once its own gates passed:
// AssignUserRole, assignUserRoleSystemGrant (SSO), grantBaselineRoleBackfill,
// AssignUserRoleWithExpiry and the access-request approval grant.
// baselineBackfill tags the row as LogRoleAssignedBackfill does.
// GROUP-ROLE-SCOPE-1 (#3546): refuses a scope the role is not meaningful at
// (requireScopeValidForRole) before writing, for every one of those callers.
//
// fence runs first in the grant's transaction (txFence, NAMEDLOCK-OVERLAP-2):
// sodUserGrantFence for every caller whose grant passed the separation-of-duties
// check, noTxFence for break-glass, which skips that check by design.
func (c *KeyorixCore) grantUserRoleAudited(ctx context.Context, fence txFence, actorID, userID, roleID uint, scope Scope, expiresAt *time.Time, baselineBackfill bool) error {
	if err := c.requireScopeValidForRole(ctx, roleID, scope); err != nil {
		return err
	}
	return txConflictFault(c.withAuditedMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
		if err := fence(ctx, tx); err != nil {
			return err
		}
		var err error
		if expiresAt != nil {
			err = tx.AssignRoleWithExpiry(ctx, userID, roleID, scope, *expiresAt)
		} else {
			err = tx.AssignRole(ctx, userID, roleID, scope)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", i18n.T("ErrorStorageFailed", nil), err)
		}
		if baselineBackfill {
			c.logRoleAssignedBackfillOn(ctx, tgt, actorID, userID, roleID, scope)
		} else {
			c.LogRoleAssignedOn(ctx, tgt, actorID, userID, roleID, scope)
		}
		return nil
	}))
}

// grantGroupRoleAudited is grantUserRoleAudited for a group grant
// (AssignRoleToGroup, AssignGroupRoleWithExpiry): the group_roles row and its
// role.group_assigned audit row commit together. Same role-scope check as
// grantUserRoleAudited: the DEMO-WALK-4 grant was a group grant (#3546).
// fence runs first in the grant's transaction (txFence, NAMEDLOCK-OVERLAP-2).
//
// GRANT-GROUP-LOCK-1 (F-GRANT-1, permanent and time-bound paths): the storage
// write does not check the group, so the group is read through tx after the
// fence and a missing or soft-deleted group is refused there. Both callers hold
// the named lock sodGrantLockKey("group", groupID), which DeleteGroup and
// RestoreGroup take too; that named lock is what serializes the two (the
// fence's in-tx key on the same name is a different Postgres advisory lock and
// does not exclude a delete). So a DeleteGroup that commits after an earlier
// check is visible to this read, and the grant (and its audit row) does not
// land on the deleted group. This is the only place in core that calls the
// storage group-grant writes (TestEveryGroupWriteChecksTheGroupUnderItsLock).
func (c *KeyorixCore) grantGroupRoleAudited(ctx context.Context, fence txFence, actorID, groupID, roleID uint, scope Scope, expiresAt *time.Time) error {
	if err := c.requireScopeValidForRole(ctx, roleID, scope); err != nil {
		return err
	}
	return txConflictFault(c.withAuditedMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
		if err := fence(ctx, tx); err != nil {
			return err
		}
		if err := requireGroupLiveOn(ctx, tx, groupID); err != nil {
			return err
		}
		var err error
		if expiresAt != nil {
			err = tx.AssignRoleToGroupWithExpiry(ctx, groupID, roleID, scope, *expiresAt)
		} else {
			err = tx.AssignRoleToGroup(ctx, groupID, roleID, scope)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", i18n.T("ErrorStorageFailed", nil), err)
		}
		c.LogGroupRoleAssignedOn(ctx, tgt, actorID, groupID, roleID, scope)
		return nil
	}))
}

// requireGroupLiveOn refuses a group id with no live row (missing or soft-deleted)
// with the group-not-found refusal (storage.ErrGroupNotFound), and reports a fault
// reading it as ErrStorageReadUnavailable, never as "not found".
func requireGroupLiveOn(ctx context.Context, st storage.Storage, groupID uint) error {
	if _, err := st.GetGroup(ctx, groupID); err != nil {
		if fault := ReadFault(err); fault != nil {
			return fault
		}
		return fmt.Errorf("group not found: %w", err)
	}
	return nil
}

// RemoveUserRole removes a role from a user at the given scope and records an
// RBAC audit event. See AssignUserRole for actorID semantics. It refuses to remove
// the last install administrator (see RemoveGlobalAdminRoleGuarded). This is the
// choke point SetUserRoles and the HTTP/gRPC role-removal handlers funnel through.
//
// #340/#525: for a global-scope (project 0, environment 0) admin-conferring role,
// the last-admin check and the removal itself must be ATOMIC — otherwise two
// concurrent removals of two different admins' role assignments could each
// observe "another admin still exists" before either write commits, stranding
// the install with zero admins. Prior to #525 this ran as
// ListGlobalAdminAssignmentsForUpdate + RemoveRole inside a single
// storage.WithTransaction closure: correct against LocalStorage (a real DB
// transaction + Postgres row lock spans both calls), but the now-deleted
// RemoteStorage's WithTransaction was a no-op passthrough — under storage.type:
// remote those were two independent
// HTTP round trips with nothing serializing them beyond globalAdminGuardMu, which
// only covers same-process callers. RemoveGlobalAdminRoleGuarded folds the check and
// the write into ONE storage call; globalAdminGuardMu is kept as a cheap
// same-process fast-path serializer (mirroring login_lockout.go's recordFailedLogin
// two-layer pattern), not as the sole correctness mechanism.
//
// FIX-2: RemoveUserRole was scope-blind past the global check — a project-scoped
// removal (scope.ProjectID != 0) fell straight through to storage.RemoveRole with
// no last-admin protection at all, even though this is THE shared primitive
// SetProjectMemberRole/RemoveProjectMember funnel through for their OWN
// project-scope guard (guardLastProjectAdmin, itself WithNamedLock-wrapped by
// those two callers per #1646). Any OTHER caller reaching this primitive
// directly at project scope — and there are several: the plain /user-roles HTTP
// route (RemoveRole, server/http/handlers/rbac.go), the gRPC RemoveRole RPC, and
// the /system RemoveRoleGrantProxy — bypassed project-admin protection entirely,
// letting a project's last roles.assign holder remove their own (or anyone's)
// project-admin grant with no refusal. Guard the primitive itself, scope-aware,
// so no entry point can bypass it going forward — the same "move the check to
// where it cannot be skipped" fix SetProjectMemberRole/RemoveProjectMember
// already apply one layer up, generalized to the actual choke point.
func (c *KeyorixCore) RemoveUserRole(ctx context.Context, actorID, userID, roleID uint, scope Scope) error {
	if scope.ProjectID == 0 && scope.EnvironmentID == 0 {
		handled, settle, err := c.removeGlobalAdminRoleIfApplicable(ctx, actorID, userID, roleID)
		if err != nil {
			return err
		}
		if handled {
			// Evict the auth cache so a just-revoked role stops authorizing on the
			// very next request instead of the up-to-30s positive-cache window every
			// other credential-lifecycle event in this package already closes
			// (password change, suspend/deactivate/delete, PAT revoke,
			// machine-identity suspend/revoke).
			c.evictUserSessionCache(ctx, userID)
			settle() // after the eviction (see removeUserRoleUnguarded)
			return nil
		}
	}
	var settle func() // appends the owed row; called after the guard lock is released
	err := c.withUserRoleRemovalGuards(ctx, userID, roleID, scope, func(ctx context.Context, fence txFence) error {
		var rerr error
		settle, rerr = c.removeUserRoleUnguarded(ctx, fence, actorID, userID, roleID, scope)
		return rerr
	})
	// settle is set only once the removal has committed; the lock is released.
	if settle != nil {
		settle()
	}
	return err
}

// withUserRoleRemovalGuards runs write under exactly the named lock and
// last-admin guard a user-role removal at this scope requires — the
// non-global-scope half of RemoveUserRole, hoisted so a SECOND caller that must
// perform the same removal through a different storage handle (the access-review
// revoke transaction, #2676) reuses this decision instead of restating it.
//
// That reuse is the point: a copy of "which lock, which guard, at which scope"
// is the same separately-maintained-second-implementation shape #2496 had to
// unwind, and the one here is load-bearing for the last-admin invariant. One
// source of truth, two writes.
//
// #1646/TOCTOU-1: the guard's read (existing roles), the guard's verdict, and
// the removal itself must all happen under ONE WithNamedLock acquisition,
// matching SetProjectMemberRole/RemoveProjectMember's shape
// (project_members.go) — two concurrent removals of two different project
// admins' grants must never both observe "another admin survives" before either
// write commits. An earlier version of RemoveUserRole ran the guard inside
// WithNamedLock but released the lock BEFORE the removal, so the lock only
// serialized the reads, not the read-then-write sequence; live-reproduced by
// TestConcurrency_RemoveUserRole_ProjectScope_ExactlyOneOfTwoAdminsRemoved.
// write therefore runs INSIDE the lock, and receives the lock-marked ctx so a
// nested same-key acquisition (or a transaction opened within it) stays correct
// — see WithNamedLock's doc comment on threading the ctx it passes.
func (c *KeyorixCore) withUserRoleRemovalGuards(ctx context.Context, userID, roleID uint, scope Scope, write func(ctx context.Context, fence txFence) error) error {
	if scope.ProjectID == 0 {
		// Global scope is handled by RemoveUserRole's own earlier branch
		// (RemoveGlobalAdminRoleGuarded fuses guard and write into one storage
		// call, so it has no separable write).
		return write(ctx, noTxFence)
	}
	if scope.EnvironmentID != 0 {
		// An environment-scoped grant never carries a project's roles.assign
		// authority, so no last-admin guard applies. It still takes the project's
		// key inside the write transaction: RemoveProjectMember lists the member's
		// grants (any environment) under that key and records each one it then
		// deletes, so a removal that slipped in between would be recorded twice.
		return write(ctx, projectKeyFence(scope.ProjectID))
	}
	return c.storage.WithNamedLock(ctx, projectAdminGuardLockKey(scope.ProjectID), func(ctx context.Context) error {
		existing, err := c.storage.GetUserRoleIDsExact(ctx, userID, scope)
		if err != nil {
			return err
		}
		after := make([]uint, 0, len(existing))
		for _, id := range existing {
			if id != roleID {
				after = append(after, id)
			}
		}
		if err := c.guardLastProjectAdmin(ctx, scope.ProjectID, userID, existing, after); err != nil {
			return err
		}
		return write(ctx, projectAdminRemovalFence(scope.ProjectID, userID, withoutRole(roleID)))
	})
}

// removeUserRoleUnguarded performs the actual role removal, audit log, and
// cache eviction WITHOUT re-running guardLastProjectAdmin -- the tail
// RemoveUserRole itself uses after its own guard above passes.
//
// Part 2 regression audit (adversarial review run 2): SetProjectMemberRole
// swapping a project's SOLE administrator directly from one admin-tier role
// to ANOTHER (both carrying roles.assign) already validates that full
// transition safely, atomically, under its own WithNamedLock, via its own
// guardLastProjectAdmin(existing, []uint{newRole.ID}) call BEFORE touching
// anything (see SetProjectMemberRole). But its removal loop used to call the
// public, guarded RemoveUserRole for the outgoing role -- whose OWN
// project-scope guard (added by this same FIX-2, above) re-derives "after"
// as "existing minus roleID", blind to the compensating AssignUserRole
// SetProjectMemberRole is about to make. For a sole admin with exactly one
// existing role, that blind re-check saw an empty "after" and refused the
// swap outright ("cannot remove or demote the project's last administrator")
// even though the operation, viewed as a whole -- which is exactly what
// SetProjectMemberRole's own upfront guard already confirmed -- never
// actually left the project without an administrator. SetProjectMemberRole
// now calls this unguarded primitive directly for its removal-loop steps,
// relying on its own already-correct, whole-operation guard instead of
// RemoveUserRole's necessarily narrower, single-call one.
//
// It returns settle (non-nil only once the removal has committed) instead of calling
// it: both callers hold a named lock around this, and during an audit outage settle
// waits up to owedAuditWait per refused row, which must not be spent holding a
// last-admin / project-admin lock. The caller calls settle after releasing the lock
// (the cache is already evicted here, so the revocation has taken effect).
func (c *KeyorixCore) removeUserRoleUnguarded(ctx context.Context, fence txFence, actorID, userID, roleID uint, scope Scope) (settle func(), err error) {
	settle, err = c.runOwedAuditMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
		if err := fence(ctx, tx); err != nil {
			return err
		}
		return c.removeUserRoleWriteOn(ctx, tx, tgt, actorID, userID, roleID, scope)
	})
	if err != nil {
		return nil, err
	}
	c.evictUserSessionCache(ctx, userID)
	return settle, nil
}

// removeUserRoleWriteOn is the user-role removal's persistent effect — the
// storage delete plus its audit event — through an explicit storage handle and
// audit target, so the access-review revoke transaction performs the IDENTICAL
// write it would outside a transaction (#2676).
//
// Deliberately excludes the auth-cache eviction: that is a process-local side
// effect with no transaction to belong to, and evicting before a commit that
// then rolls back would let a concurrent request re-cache the pre-removal state
// and keep serving it for the rest of the TTL. The transactional caller evicts
// AFTER its commit instead.
func (c *KeyorixCore) removeUserRoleWriteOn(ctx context.Context, st storage.Storage, tgt auditTarget, actorID, userID, roleID uint, scope Scope) error {
	if err := st.RemoveRole(ctx, userID, roleID, scope); err != nil {
		return fmt.Errorf("%s: %w", i18n.T("ErrorStorageFailed", nil), err)
	}
	c.LogRoleRemovedOn(ctx, tgt, actorID, userID, roleID, scope)
	return nil
}

// removeGlobalAdminRoleIfApplicable performs RemoveUserRole's global-scope
// admin-conferring-role removal (the #340/#525 atomic path) when roleID carries
// the structural admin-bypass flag (adminBypassRoleIDSlice, #2496), returning
// handled=true (removal performed or refused) in that case. handled=false means
// roleID is not a global-admin role
// and the caller should fall through to the ordinary removal path. Split out of
// RemoveUserRole so globalAdminGuardMu's critical section stays scoped to
// exactly this branch — it must never be held while the function's OTHER branch
// (the project-scope guard below) acquires storage.WithNamedLock, or a
// project-scope RemoveUserRole call racing a SetProjectMemberRole/
// RemoveProjectMember call (which acquires WithNamedLock BEFORE calling back
// into RemoveUserRole, per #1646) would lock-order-invert: the former acquires
// globalAdminGuardMu then waits on WithNamedLock, the latter holds WithNamedLock
// and waits on globalAdminGuardMu.
//
// #2658: the storage-level check now counts only LIVE holders (see
// LocalStorage.globalAdminAssignmentHasLiveHolder), so its verdict depends on
// user, group and membership state that DeleteGroup, RemoveUserFromGroup,
// RemoveRoleFromGroup, SuspendUser, DeleteUser and SCIM change. Every one of
// those writers holds lastAdminGuardLockKey across its own last-admin check and
// write, so this path takes the SAME key, making the two sides mutually
// exclusive across replicas. The named lock is taken OUTSIDE
// globalAdminGuardMu: a caller already holding lastAdminGuardLockKey re-enters
// it (WithNamedLock is re-entrant per ctx) and then takes the mutex, the same
// named-lock-then-mutex order as here, so the two can never invert.
func (c *KeyorixCore) removeGlobalAdminRoleIfApplicable(ctx context.Context, actorID, userID, roleID uint) (handled bool, settle func(), err error) {
	ids, err := c.adminBypassRoleIDSlice(ctx)
	if err != nil {
		// #2496: fail closed. Treating a resolution failure as "roleID is not an
		// admin role" would hand the caller the unguarded removal path on exactly
		// the failure mode this guard exists to survive. handled=true so
		// RemoveUserRole stops here and surfaces the error rather than falling
		// through.
		return true, nil, err
	}
	if !slices.Contains(ids, roleID) {
		return false, nil, nil
	}
	err = c.storage.WithNamedLock(ctx, lastAdminGuardLockKey, func(ctx context.Context) error {
		c.globalAdminGuardMu.Lock()
		defer c.globalAdminGuardMu.Unlock()
		// AUDIT-TX-3: the removal and the record of its owed audit row commit
		// together (RemoveGlobalAdminRoleGuarded nests as a savepoint in tx).
		var rerr error
		settle, rerr = c.runOwedAuditMutation(ctx, func(tx storage.Storage, tgt auditTarget) error {
			if err := tx.RemoveGlobalAdminRoleGuarded(ctx, userID, roleID, ids); err != nil {
				return err
			}
			c.LogRoleRemovedOn(ctx, tgt, actorID, userID, roleID, Scope{})
			return nil
		})
		return rerr
	})
	return true, settle, err
}

// The roles that confer install-wide administration when held at the global
// scope (project 0) are resolved structurally, from
// models.Role.BypassesPermissionChecks — see adminBypassRoleIDSet
// (admin_roles.go), the single source of truth (#2496). Removing the last such
// assignment leaves the install with no one able to manage users, roles, or
// settings, which is what the guards above refuse.
