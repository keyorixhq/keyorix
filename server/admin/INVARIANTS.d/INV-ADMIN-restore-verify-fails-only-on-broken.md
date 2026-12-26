- **INV-ADMIN-restore-verify-fails-only-on-broken** The automatic verify-audit at the end of
  `admin restore` (`runVerifyRestoredAudit`, SQLite and PostgreSQL) prints the verdict and fails
  the restore (exit 1, "do not trust this restore") only on BROKEN; VALID, REPAIRED, SEALED,
  RESTARTED and INDETERMINATE are reported and pass, as verify-audit documents them. Why:
  INFOSEC-AUDIT-VERIFY-1 row 39 (a widened check would refuse every sealed or repaired trail, a
  narrowed one would install a tampered one silently). Guard:
  `TestAdminRestore_VerifyFailsOnlyOnBroken` (each verdict from the real write path, read under
  the KEK-derived key; SQLite and PostgreSQL, RESTARTED SQLite only).
