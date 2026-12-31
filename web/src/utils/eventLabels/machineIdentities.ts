// Audit event labels: Machine identities.
// Group module of EVENT_LABELS (see ./index.ts for where a new event goes).

export const MACHINE_IDENTITIES_LABELS: Readonly<Record<string, string>> = {
    'machine_identity.created': 'Machine identity created',
    'machine_identity.token_issued': 'Machine token issued',
    'machine_identity.token_rotated': 'Machine token rotated',
    'machine_identity.token_revoked': 'Machine token revoked',
    'machine_identity.names_listed': 'Machine identity listed secret names',
    'machine_identity.role_granted': 'Machine role granted',
    'machine_identity.role_removed': 'Machine role removed',
    'machine_identity.activated': 'Machine identity activated',
    'machine_identity.suspended': 'Machine identity suspended',
    'machine_identity.oidc_bound': 'OIDC trust bound to machine identity',
    'machine_identity.oidc_unbound': 'OIDC trust removed from machine identity',
};
