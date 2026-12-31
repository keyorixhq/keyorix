// Audit event labels: Accounts, sign-in and setup links.
// Group module of EVENT_LABELS (see ./index.ts for where a new event goes).

export const ACCOUNTS_LABELS: Readonly<Record<string, string>> = {
    'account.locked': 'Account locked',
    'account.unlocked': 'Account unlocked',
    'account.suspended': 'Account suspended',
    'account.sessions_revoked': 'Sessions revoked',
    'account.setup_completed': 'Account setup completed',
    'account.reactivated': 'Account reactivated',
    'account.password_reset_required': 'Password reset required',
    'auth.account_setup_completed': 'Account setup completed',
    'auth.login_error': 'Login error',
    'auth.one_time_password_expired': 'One-time password expired',
    'auth.password_reuse_refused': 'Password reuse refused',
    'credential.displayed_out_of_band': 'Credential shown out of band',
    'setup_link.delivered': 'Setup link delivered',
    'setup_token.issued': 'Setup link issued',
    'setup_token.consumed': 'Setup link used',
    'setup_token.expired': 'Setup link expired',
    'user.admin_rank_ceiling_refused': 'Admin rank change refused',
    'user.credentials_revoked': 'User credentials revoked',
    'user.one_time_password_reissued': 'One-time password reissued',
    'user.one_time_password_reissue_restricted': 'One-time password reissue refused',
    'impersonation.start': 'Impersonation started',
    'impersonation.end': 'Impersonation ended',
    'impersonation.start_failed': 'Impersonation failed',
};
