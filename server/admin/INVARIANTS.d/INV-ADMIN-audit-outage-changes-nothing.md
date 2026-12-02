- **INV-ADMIN-audit-outage-changes-nothing** A state-changing `keyorix-server admin` command
  never reports success with its audit record missing (#4720). `encryption init`, `rotate`,
  `upgrade-aad`, `fix-perms`, `rotate-kek`, `migrate-provider` and its `cleanup`, and
  `auth-encryption enable`/`rotate`/`migrate` write their event inside internal/encryptionops
  (`runEncryptionopsAuditedAction`, `encryptionops.WithAuditFirst`), after the operation's own
  refusal checks and before its first write; `clear-stale-salt-pending` writes it before it
  acts (`runAuditedAdminAction`). An audit outage exits non-zero with nothing changed, a
  command encryptionops refuses (key lock held, wrong passphrase) writes no row, and a failed
  action appends `<event>_failed`. `admin restore` and `--recover` keep the restore journal
  (the server refuses to start) until `admin.restore_completed`, `admin.restore_rollback_override`
  and `admin.restore_recovered` are written. The first-boot connector binding commits with its
  audit event. Why: these commands used to print a note and exit 0 when the write failed. Guard:
  `encryption_audit_failclosed_test.go` (`TestEncryptionCommands_AuditOutage_ChangeNothing`,
  `TestClearStaleSaltPending_AuditOutage_RemovesNothing`), `encryption_audit_refusal_test.go`
  (`TestEncryptionCommands_RefusedByEncryptionops_WriteNoAuditRows`,
  `TestRotateKEKAndMigrateProvider_AuditOutage_KeysUntouched`), internal/encryptionops
  `audit_first_test.go`, `restore_audit_failclosed_test.go`
  (the Postgres roll-back case pg-gated), `admin_audit_failclosed_test.go`,
  `server/connect_ownership_audit_failclosed_test.go`. Not covered, best effort on purpose: the
  `<event>_failed` write after a failed action (for `init` and `auth-encryption enable`
  without keys also after a wrong passphrase: their key creation is the passphrase check),
  `admin init`/`migrate`, the commands that print or write key material, and the key-set
  manifest boot events (`TestReconcileKeySet_AuditSinkFailureIsBestEffort`).
<!-- section: Backup and restore -->
