// Audit event labels: Server TLS certificate (ADR-126).
// Group module of EVENT_LABELS (see ./index.ts for where a new event goes).

export const TLS_LABELS: Readonly<Record<string, string>> = {
    'tls.cert_reloaded': 'Server TLS certificate reloaded',
    'tls.reload_rejected': 'Server TLS certificate change refused',
    'tls.ca_created': 'Private CA created',
    'tls.leaf_issued': 'Server TLS certificate issued by the private CA',
    'tls.leaf_renewal_failed': 'Server TLS certificate renewal failed',
    'tls.acme_certificate_obtained': 'Server TLS certificate obtained from the ACME CA',
    'tls.ca_rotation_staged': 'Private CA rotation staged',
    'tls.ca_rotation_staged_failed': 'Private CA rotation staging failed',
    'tls.ca_rotated': 'Private CA rotated',
    'tls.ca_rotated_failed': 'Private CA rotation failed',
    'tls.ca_rotation_cancelled': 'Staged private CA rotation cancelled',
    'tls.issuer_reissued': 'Private CA issuer re-issued',
    'tls.issuer_reissued_failed': 'Private CA issuer re-issue failed',
    'tls.names_changed': 'Server certificate names changed',
    'tls.names_changed_failed': 'Server certificate name change failed',
    'tls.source_changed': 'Server certificate source changed',
    'tls.source_changed_failed': 'Server certificate source change failed',
};
