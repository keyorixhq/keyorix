// Audit event labels: Break-glass, admin.
// Group module of EVENT_LABELS (see ./index.ts for where a new event goes).

export const BREAK_GLASS_ADMIN_LABELS: Readonly<Record<string, string>> = {
    'break_glass.activated': 'Break-glass activated',
    'break_glass.revoked': 'Break-glass revoked',
    'break_glass.reviewed': 'Break-glass reviewed',
    'admin.backup_created': 'Backup created',
    'admin.backup_refused': 'Backup refused (key rotation staging file present)',
    'admin.restore_completed': 'Restore completed',
    'admin.restore_rollback_override': 'Restore of an older backup forced (rollback check overridden)',
    'admin.restore_recovered': 'Interrupted restore recovered',
    'admin.restore_credentials_kept': "Restore kept the backup's credentials (--keep-credentials)",
    'admin.restore_forensic_keyless_verify':
        'Restore verified the audit chain without the checkpoint key (--forensic-keyless-verify)',
    'admin.init': 'Server initialized',
    'admin.migrate': 'Database migrated',
    'admin.reset_mfa': 'MFA reset by admin command',
    'admin.reset_mfa_failed': 'MFA reset by admin command failed',
    'admin.recovery_key.generated': 'Recovery key generated',
    'admin.recovery_key.rotated': 'Recovery key rotated',
    'admin.recover_admin': 'Admin recovered',
    'admin.recover_admin_failed': 'Admin recovery failed',
    'admin.login_lockout_cleared': 'Login lockout cleared',
    'admin.login_lockout_clear_failed': 'Login lockout clear failed',
    'admin.csrf.rotate_key': 'CSRF signing key rotated by admin command',
    'admin.csrf.rotate_key_failed': 'CSRF signing key rotation by admin command failed',
    'admin.keyless_mode_enabled_at_startup': 'Keyless mode enabled at startup',
    'break_glass.review_overdue': 'Break-glass review overdue',
};
