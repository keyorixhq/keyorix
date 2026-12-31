// Audit event labels: Anomalies and security posture.
// Group module of EVENT_LABELS (see ./index.ts for where a new event goes).

export const ANOMALIES_LABELS: Readonly<Record<string, string>> = {
    'security.anomaly_detected': 'Anomaly detected',
    'security.anomaly_acknowledged': 'Anomaly acknowledged',
    'anomaly.business_hours_configured': 'Business hours configured',
    'anomaly_config.updated': 'Anomaly settings updated',
    'security.posture_baseline_recorded': 'Security baseline recorded',
    'security.posture_setting_changed': 'Security setting changed',
};
