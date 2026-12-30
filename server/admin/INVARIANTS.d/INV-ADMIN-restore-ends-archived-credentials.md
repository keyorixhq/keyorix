- **INV-ADMIN-restore-ends-archived-credentials** By default `admin restore` ends, in its load
  transaction after the pre-install verification and before the commit, every credential the
  archive carried: sessions, WebAuthn ceremonies, MFA challenges, step-up tokens and grants,
  SSO login states and password-reset rows are deleted; personal access tokens and machine
  credentials are marked revoked (the retired `api_tokens` table, revoked here until #2541,
  no longer exists and is skipped when an old archive is loaded); unused MFA recovery
  codes are marked used (a code used before the backup keeps its `used_at`); active setup
  links are marked expired. Dynamic-secret leases are not touched. The restore says so in the
  `admin.restore_completed` text (no event of its own, so a default restore writes as many
  audit rows as before). `--keep-credentials` skips the step and records
  `admin.restore_credentials_kept` after `admin.restore_completed`, like `--allow-rollback`. Why: REDTEAM D-2, DATA F4, ASBUILT-1 decision 3(b)
  (2026-12-25): a token revoked or a code used after the backup became valid again on
  restore, and anyone holding a copy of the archive held live credentials. Guard:
  `TestAdminRestore_EndsRestoredCredentials_SQLite` / `_Postgres` (pg-gated) (a real backup of
  a deployment holding one of each, default and `--keep-credentials`, the audit record of each).
  **Not covered**: credentials held outside the database (issued dynamic-secret credentials,
  the bootstrap or metrics token files) are not ended; a credential table added later is not
  ended unless it is added to `endRestoredCredentials`.
<!-- section: Backup and restore -->
