- **INV-ADMIN-restore-verify-fails-only-on-broken** `admin restore` verifies the archive's
  audit chain inside its load transaction, after the rows are loaded and before anything is
  committed or installed (`verifyArchiveChainInTx`, SQLite staged file and PostgreSQL load
  transaction alike), under the checkpoint key unwrapped from the archive's own key files. It
  prints the verdict and refuses the restore (nothing installed, the live database and key
  files left in place, recorded as `admin.restore_refused` class `audit-chain`) only on
  BROKEN; VALID, REPAIRED, SEALED, RESTARTED and INDETERMINATE (an archive with no signed
  checkpoint at all) are reported and restored, as verify-audit documents them. A check without
  the checkpoint key is refused unless `--forensic-keyless-verify`, which is recorded as
  `admin.restore_forensic_keyless_verify` and still refuses BROKEN. The walk runs inside a
  savepoint rolled back afterwards, so a read auditverify tolerates cannot abort the PostgreSQL
  load. Why: INFOSEC-AUDIT-VERIFY-1 row 39 (a widened check would refuse every sealed or
  repaired trail, a narrowed one would install a tampered one silently); AUDIT D3 and
  ASBUILT-1 decision 2(a) (2026-12-25: verifying only after install left a BROKEN archive in
  place). Guard: `TestAdminRestore_PreInstallVerifyRefusesOnlyBroken` (each verdict from the
  real write path, read through a transaction under the KEK-derived key, plus the keyless
  cases; SQLite and PostgreSQL, RESTARTED SQLite only),
  `TestAdminRestore_BrokenArchiveRefusedBeforeInstall` (fresh target: no database created) and
  `TestAdminRestore_BrokenChainRefusedBeforeInstall_KeepsLiveDB_SQLite` (over a working
  deployment: nothing moved aside, the deployment still usable). **Not covered**: in the
  normal path the checkpoint key is unwrapped with the manifest key, so a keyless pre-install
  check is reachable only if that unwrap yields no checkpoint key; `--recover` of a journal an
  older binary wrote (no `verified_before_install`) still verifies after install, failing on
  BROKEN and, without the flag, on a key it cannot derive.
