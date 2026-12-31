// Audit event labels: Key rotation and encryption.
// Group module of EVENT_LABELS (see ./index.ts for where a new event goes).

export const ENCRYPTION_LABELS: Readonly<Record<string, string>> = {
    'encryption.keyset_rotation_finished': 'Encryption key rotation finished',
    'encryption.keyset_manifest_adopted': 'Encryption key set adopted',
    'encryption.key_provider_fallback_downgrade': 'Key provider fell back to a weaker mode',
    'encryption.kms_context_fallback_used': 'KMS context fallback used',
    'crypto.gcpkms_aad_fallback': 'Cloud KMS context fallback used',
    'admin.encryption.init': 'Encryption initialized',
    'admin.encryption.rotate': 'Data encryption keys rotated',
    'admin.encryption.rotate_kek': 'Key encryption key rotated',
    'admin.encryption.upgrade_aad': 'Encrypted data upgraded to bound context',
    'admin.encryption.fix_perms': 'Key file permissions fixed',
    'admin.encryption.migrate_provider': 'Key provider migrated',
    'admin.encryption.migrate_provider_cleanup': 'Old key provider cleaned up',
    'admin.encryption.clear_stale_salt_pending': 'Unused key rotation staging file removed',
    'admin.encryption.cleanup_old_keys': 'Old key copies removed',
    'admin.encryption.cleanup_old_keys_preview': 'Old key copies listed (dry run)',
    'admin.encryption.cleanup_old_keys_refused': 'Old key copy removal refused',
    'admin.encryption.auth_encryption_enable': 'Auth data encryption enabled',
    'admin.encryption.auth_encryption_rotate': 'Auth data encryption key rotated',
    'admin.encryption.auth_encryption_migrate': 'Auth data encrypted',
    // The admin tree records these before the command acts, then
    // `<event>_failed` when the command fails after that (server/admin
    // runAuditedAdminAction / runEncryptionopsAuditedAction).
    'admin.encryption.init_failed': 'Encryption initialization failed',
    'admin.encryption.rotate_failed': 'Data encryption key rotation failed',
    'admin.encryption.rotate_kek_failed': 'Key encryption key rotation failed',
    'admin.encryption.upgrade_aad_failed': 'Encrypted data upgrade to bound context failed',
    'admin.encryption.fix_perms_failed': 'Key file permission fix failed',
    'admin.encryption.migrate_provider_failed': 'Key provider migration failed',
    'admin.encryption.migrate_provider_cleanup_failed': 'Old key provider cleanup failed',
    'admin.encryption.clear_stale_salt_pending_failed': 'Unused key rotation staging file removal failed',
    'admin.encryption.cleanup_old_keys_failed': 'Old key copy removal failed',
    'admin.encryption.auth_encryption_enable_failed': 'Auth data encryption enable failed',
    'admin.encryption.auth_encryption_rotate_failed': 'Auth data encryption key rotation failed',
    'admin.encryption.auth_encryption_migrate_failed': 'Auth data encryption failed',
};
