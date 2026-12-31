// Audit event labels: MFA reset and security keys.
// Group module of EVENT_LABELS (see ./index.ts for where a new event goes).

export const MFA_RESET_LABELS: Readonly<Record<string, string>> = {
    'mfa.reset_requested': 'MFA reset requested',
    'mfa.reset_approved': 'MFA reset approved',
    'mfa.reset_cancelled': 'MFA reset cancelled',
    'mfa.reset': 'MFA reset',
    'security.require_mfa_grace_ended': 'MFA grace period ended',
    'project.mfa_requirement_enabled': 'Project MFA requirement enabled',
    'project.mfa_requirement_disabled': 'Project MFA requirement disabled',
    'webauthn.registered': 'Security key registered',
    'webauthn.credential_removed': 'Security key removed',
    'webauthn.login_verified': 'Security key login verified',
    'webauthn.passwordless_login': 'Passwordless login',
    'webauthn.failed': 'Security key check failed',
    'webauthn.clone_detected': 'Security key clone detected',
};
