- **INV-ADMIN-audit-outage-changes-nothing** A state-changing `keyorix-server admin` command
  never reports success with its audit record missing (#4720). `encryption init`, `rotate`,
  `upgrade-aad`, `fix-perms`, `rotate-kek`, `migrate-provider` and its `cleanup`, and
  `auth-encryption enable`/`rotate`/`migrate` write their event inside internal/encryptionops
  (`runEncryptionopsAuditedAction`, `encryptionops.WithAuditFirst`), after the operation's own
  refusal checks and before its first write; `clear-stale-salt-pending` writes it before it
  acts (`runAuditedAdminAction`). An audit outage exits non-zero with nothing changed, a
  command encryptionops refuses (key lock held, wrong passphrase) writes no row, and a failed
  action appends `<event>_failed`. `admin init` and `admin migrate` write theirs strictly after
  the action (`auditAdminAction`; neither can come first: init runs before the chain exists, and
  migrate's audit write opens the storage whose open is the migration), so an outage exits
  non-zero and a re-run records it. These, the restore commit below and `runAuditedAdminAction`
  without an audit chain are ADR-112 Amendment 9's named act-then-row exemption (rule 10). `admin restore` and `--recover` keep the restore journal
  (the server refuses to start) until `admin.restore_completed`, `admin.restore_rollback_override`
  and `admin.restore_recovered` are written. `recover-admin` writes `admin.recover_admin` in its reset
  transaction, as `reset-mfa` writes `admin.reset_mfa`, so an outage resets nothing and no
  one-time password is printed (FIX-AUDIT-OUTAGE-ADMIN-CLI-1 G6). `recovery-key rotate` stores the
  new verifier and `admin.recovery_key.<action>` in one transaction (an outage keeps the old key and
  destroys the new one); `backup` writes `admin.backup_created` strictly after its snapshot and removes
  the archive when the row is refused; `audit export-checkpoint-key` writes its row before the key
  file (`runAuditedAdminAction`) (FIX-AUDIT-OUTAGE-ADMIN-CLI-1 G7), and `audit export-checkpoint`
  writes `admin.audit_checkpoint_exported` before the export file the same way (AUDIT-EXPORT-WRAP-1),
  and the best-effort writer `recordAdminAction` is gone. The first-boot connector binding commits with its
  audit event. Why: these commands used to print a note and exit 0 when the write failed. Guard:
  `encryption_audit_failclosed_test.go` (`TestEncryptionCommands_AuditOutage_ChangeNothing`,
  `TestClearStaleSaltPending_AuditOutage_RemovesNothing`), `encryption_audit_refusal_test.go`
  (`TestEncryptionCommands_RefusedByEncryptionops_WriteNoAuditRows`,
  `TestRotateKEKAndMigrateProvider_AuditOutage_KeysUntouched`), internal/encryptionops
  `audit_first_test.go`, `init_migrate_audit_strict_test.go`, `restore_audit_failclosed_test.go`
  (the Postgres roll-back case pg-gated), `admin_audit_failclosed_test.go`,
  `recover_admin_audit_outage_test.go`, `key_material_audit_outage_test.go` and
  `audit_export_checkpoint_audit_outage_test.go` (SQLite, the Postgres twins pg-gated),
  `server/connect_ownership_audit_failclosed_test.go`. Not covered, best effort on purpose: the
  `<event>_failed` write after a failed action (for `init` and `auth-encryption enable`
  without keys also after a wrong passphrase: their key creation is the passphrase check),
  `admin init` on PostgreSQL before the schema exists (the write would migrate it, #3523;
  `TestAdminInit_PostgresWithoutSchema_UnrecordedByDesign`, pg-gated), and the key-set
  manifest boot events (`TestReconcileKeySet_AuditSinkFailureIsBestEffort`).
<!-- section: Backup and restore -->
