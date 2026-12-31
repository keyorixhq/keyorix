// Audit event labels: Compliance, data retention, Connect.
// Group module of EVENT_LABELS (see ./index.ts for where a new event goes).

export const COMPLIANCE_LABELS: Readonly<Record<string, string>> = {
    'compliance.snapshot_taken': 'Compliance snapshot taken',
    'compliance.digest_sent': 'Compliance digest sent',
    'compliance.digest_skipped_no_channel': 'Compliance digest skipped: no channel',
    'compliance.evidence_exported': 'Evidence exported',
    'compliance.evidence_delivery_failed': 'Evidence delivery failed',
    'audit.exported': 'Audit log exported',
    'audit.checkpoint_written': 'Audit checkpoint written on demand',
    'secret.access_log_exported': 'Secret access log exported',
    'compliance.evidence_verified': 'Evidence verified',
    'compliance.crypto_inventory_read': 'Crypto inventory viewed',
    'data_retention.policy_configured': 'Retention policy configured',
    'data.legal_hold_placed': 'Legal hold placed',
    'data.legal_hold_lifted': 'Legal hold lifted',
    'data.purged': 'Data purged',
    'data.retention_purged': 'Expired data purged',
    'connect.project_binding_create': 'Project binding created',
    'connect.ref_grant_create': 'Connect grant created',
    'connect.ref_grant_delete': 'Connect grant removed',
    'connect.secret_read': 'Secret read through Connect',
};
