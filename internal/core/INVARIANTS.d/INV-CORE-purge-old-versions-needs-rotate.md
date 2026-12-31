- **INV-CORE-purge-old-versions-needs-rotate** `PurgeOldSecretVersions` removes every
  version of one secret except the current one, only for an actor who may rotate that
  secret (`requireSecretActionGate` with `secrets.write` and `SecretActionRotate`; a write
  share elevates it exactly as it elevates rotate), and only with the removal and its
  `secret.old_versions_purged` row (the count, never a value) committing together: a
  refused or failed purge removes nothing. The REST route refuses a body without
  `"confirm": true`, and answers 409 while a deployment-wide legal hold is active (the
  transaction's first statement is `refuseUnderLegalHoldInTx`; nothing is removed). Why: INFOSEC-VERSION-RETENTION-1 (rotation alone keeps the leaked
  value). Guard: `TestPurgeOldSecretVersions_KeepsOnlyTheCurrentVersion`,
  `TestPurgeOldSecretVersions_NeedsRotatePermission`,
  `TestPurgeOldSecretVersions_AuditFailureRemovesNothing`, the `purge-old-secret-versions`
  subtests of `TestHoldOrderedDeleters_*` (`internal/core`, SQLite and
  PostgreSQL), `TestPurgeOldSecretVersions_Handler` (`server/http/handlers`),
  `TestWriteShareMatrix_EverySecretsWriteRoute` (`server/http`), the
  `secret.purge_old_versions` op of `TestAuthzDiffSweep` (`server/authzdiff`).
