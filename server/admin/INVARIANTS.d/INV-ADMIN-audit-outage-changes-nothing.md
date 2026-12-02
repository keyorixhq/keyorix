- **INV-ADMIN-audit-outage-changes-nothing** A state-changing `keyorix-server admin` command
  never reports success with its audit record missing (#4720). `encryption init`, `rotate`,
  `upgrade-aad`, `fix-perms`, `clear-stale-salt-pending`, `migrate-provider cleanup` and
  `auth-encryption enable`/`rotate`/`migrate` write their event before they act
  (`runAuditedAdminAction`): an audit outage exits non-zero with nothing changed, and a failed
  action appends `<event>_failed`. `admin restore` and `--recover` keep the restore journal
  (the server refuses to start) until `admin.restore_completed`, `admin.restore_rollback_override`
  and `admin.restore_recovered` are written. The first-boot connector binding commits with its
  audit event. Why: these commands used to print a note and exit 0 when the write failed. Guard:
  `encryption_audit_failclosed_test.go` (`TestEncryptionCommands_AuditOutage_ChangeNothing`,
  `TestClearStaleSaltPending_AuditOutage_RemovesNothing`), `restore_audit_failclosed_test.go`
  (the Postgres roll-back case pg-gated), `admin_audit_failclosed_test.go`,
  `server/connect_ownership_audit_failclosed_test.go`. Not covered, best effort on purpose: the
  `<event>_failed` write after a failed action, the `admin.encryption.rotate_kek` and
  `migrate_provider` rows (the core key-transition record gates those key changes; pinned by
  `TestRotateKEK_`/`TestMigrateProvider_AdminAuditOutage_KeyChangeStillRecordedByTransition`),
  `admin init`/`migrate`, the commands that print or write key material, and the key-set
  manifest boot events (`TestReconcileKeySet_AuditSinkFailureIsBestEffort`).
<!-- section: Backup and restore -->
