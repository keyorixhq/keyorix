// Audit event labels: MFA.
// Group module of EVENT_LABELS (see ./index.ts for where a new event goes).

export const MFA_LABELS: Readonly<Record<string, string>> = {
    'mfa.enrolled': 'MFA enrolled',
    'mfa.activated': 'MFA activated',
    'mfa.disabled': 'MFA disabled',
    'mfa.login_verified': 'MFA login verified',
    'mfa.stepup_verified': 'MFA step-up verified',
    'mfa.reauth_verified': 'MFA re-authentication verified',
    'mfa.recovery_used': 'MFA recovery code used',
    'mfa.recovery_codes_regenerated': 'MFA recovery codes regenerated',
    'mfa.failed': 'MFA failed',
    'mfa.error': 'MFA error',
};
