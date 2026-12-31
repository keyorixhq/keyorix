// Audit event labels: SCIM.
// Group module of EVENT_LABELS (see ./index.ts for where a new event goes).

export const SCIM_LABELS: Readonly<Record<string, string>> = {
    'scim.user_provisioned': 'SCIM user provisioned',
    'scim.user_updated': 'SCIM user updated',
    'scim.user_deprovisioned': 'SCIM user deprovisioned',
    'scim.group_provisioned': 'SCIM group provisioned',
    'scim.group_updated': 'SCIM group updated',
    'scim.group_deprovisioned': 'SCIM group deprovisioned',
    'scim.first_login_completed': 'SCIM user first login',
};
