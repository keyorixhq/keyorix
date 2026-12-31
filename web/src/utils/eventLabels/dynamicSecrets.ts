// Audit event labels: Dynamic secrets.
// Group module of EVENT_LABELS (see ./index.ts for where a new event goes).

export const DYNAMIC_SECRETS_LABELS: Readonly<Record<string, string>> = {
    'dynamic_secret.config_created': 'Dynamic-secret config created',
    'dynamic_secret.config_enabled': 'Dynamic-secret config enabled',
    'dynamic_secret.config_disabled': 'Dynamic-secret config disabled',
    'dynamic_secret.config_classified': 'Dynamic-secret config reclassified',
    'dynamic_secret.config_admin_dsn_updated': 'Dynamic-secret admin connection replaced',
    'dynamic_secret.config_insecure_transport': 'Dynamic-secret admin connection saved without certificate check',
    'dynamic_secret.bulk_revoke': 'Dynamic leases revoked in bulk',
    'dynamic_secret.project_cascade_revoke': 'Dynamic leases revoked with their project',
    'dynamic_secret.environment_cascade_revoke': 'Dynamic leases revoked with their environment',
    'dynamic_lease.issued': 'Dynamic lease issued',
    'dynamic_lease.insecure_transport': 'Dynamic lease issued over unverified connection',
    'dynamic_lease.renewed': 'Dynamic lease renewed',
    'dynamic_lease.revoked': 'Dynamic lease revoked',
    'dynamic_lease.revoke_failed': 'Dynamic lease revoke failed',
};
