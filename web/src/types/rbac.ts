export interface Permission {
    id: number;
    name: string;
    description: string;
    resource: string;
    action: string;
}

/**
 * Where a role may be granted (#3546): global = only with no project (install-wide),
 * project = only on a project (optionally one environment), any = either.
 */
export type RoleAssignableScope = 'global' | 'project' | 'any';

export const ROLE_ASSIGNABLE_SCOPE_LABELS: Record<RoleAssignableScope, string> = {
    project: 'Per project only',
    global: 'Install-wide only',
    any: 'Install-wide or per project',
};

export interface Role {
    id: number;
    name: string;
    description: string;
    // Always sent by the server (roleWire); true for the built-in roles that skip
    // per-permission checks.
    bypasses_permission_checks: boolean;
    // Always sent by the server (roleWire); normalized to 'project' if absent.
    assignable_scope: RoleAssignableScope;
}

export interface RoleWithPermissions extends Role {
    permissions: Permission[];
}

// A role granted to a group, with the scope it applies at (project_id /
// environment_id, 0 = not scoped; 0/0 = global) and the grant's optional
// time-bound expiry (absent = permanent).
export interface GroupRoleGrant {
    id: number;
    name: string;
    description: string;
    project_id: number;
    environment_id: number;
    expires_at?: string;
}

export interface GroupRoles {
    group_id: number;
    // null (not []) when the group holds no role grants.
    roles: GroupRoleGrant[] | null;
}

// A secret a group can reach via shares (normalized from the server's SecretNode).
export interface GroupSharedSecret {
    id: number;
    name: string;
    type: string;
}

// The server's row cap on a group's share fetch. The API sends only `truncated`, not
// the number, so it is kept here, once. Mirrors maxUnboundedListRows in
// internal/storage/store/entry.go (see also maxShareViewBatchSize in
// internal/core/sharing_query.go); change them together.
export const GROUP_SHARES_FETCH_CAP = 10000;

// The shared-secrets view of a group. truncated is true when the server's share
// fetch reached its row cap (GROUP_SHARES_FETCH_CAP), so the list may be missing secrets.
export interface GroupSharedSecrets {
    secrets: GroupSharedSecret[];
    truncated: boolean;
}

export interface UserRoleAssignment {
    user_id: number;
    username: string;
    email: string;
    roles: Role[];
}

export interface Group {
    id: number;
    name: string;
    description: string;
    member_count?: number;
}

export type BuiltInRole =
    | 'super_admin'
    | 'admin'
    | 'editor'
    | 'viewer'
    | 'auditor'
    | 'system_admin'
    | 'system_auditor'
    | 'system_viewer'
    | 'project_admin'
    | 'project_developer'
    | 'project_viewer'
    | 'project_auditor'
    | 'alert_operator';

// Mirrors builtinRoleNames in internal/core/auth_bootstrap.go: the server refuses to
// update or delete these (core.IsBuiltinRole). Keep the two lists in step.
export const BUILT_IN_ROLES: BuiltInRole[] = [
    'super_admin',
    'admin',
    'editor',
    'viewer',
    'auditor',
    'system_admin',
    'system_auditor',
    'system_viewer',
    'project_admin',
    'project_developer',
    'project_viewer',
    'project_auditor',
    'alert_operator',
];
