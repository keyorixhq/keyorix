// Audit event labels: RBAC.
// Group module of EVENT_LABELS (see ./index.ts for where a new event goes).

export const RBAC_LABELS: Readonly<Record<string, string>> = {
    'role.created': 'Role created',
    'role.updated': 'Role updated',
    'role.deleted': 'Role deleted',
    'role.assigned': 'Role assigned',
    'role.removed': 'Role removed',
    'role.expired': 'Role expired',
    'role.group_assigned': 'Role assigned to group',
    'role.group_removed': 'Role removed from group',
    'permission.assigned': 'Permission granted',
    'permission.removed': 'Permission revoked',
    'group.created': 'Group created',
    'group.updated': 'Group updated',
    'group.deleted': 'Group deleted',
    'group.restored': 'Group restored',
    'group.member_added': 'Added to group',
    'group.member_removed': 'Removed from group',
};
