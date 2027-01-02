// Audit event labels: Auth.
// Group module of EVENT_LABELS (see ./index.ts for where a new event goes).

export const AUTH_LABELS: Readonly<Record<string, string>> = {
    'auth.login': 'Login',
    'auth.logout': 'Logout',
    'auth.login_failed': 'Login failed',
    'auth.password_changed': 'Password changed',
    'auth.password_reset': 'Password reset',
    'auth.sso_login': 'SSO login',
    'auth.sso_login_session_failed': 'SSO login failed: session not created',
    'auth.sso_jit_provisioned': 'SSO user provisioned',
    'auth.sso_groups_synced': 'SSO groups synced',
    'auth.sso_roles_synced': 'SSO roles synced',
    'auth.sso_linked': 'SSO account linked',
    'auth.sso_unlinked': 'SSO identity unlinked from account',
    'auth.sso_bound_elsewhere_refused': 'SSO login refused: account belongs to another SSO identity',
    'auth.sso_link_admin_refused': 'SSO link refused: administrator account',
    'auth.sso_login_refused': 'SSO login refused: account not active',
    'auth.sso_reconcile_refused': 'SSO login refused: group or role sync incomplete',
    'auth.sso_reconcile_last_admin_removal_refused': 'SSO login refused: last administrator would be removed',
    'auth.session_reuse_detected': 'Session reuse detected',
    'auth.session_reuse_family_revoke_failed': 'Sessions not revoked after reuse was detected',
    'auth.session_revocation_failed': 'Session revocation failed',
    'session.revoked': 'Session revoked',
    'auth.session_second_factor_confirmed': 'Second factor confirmed for session',
};
