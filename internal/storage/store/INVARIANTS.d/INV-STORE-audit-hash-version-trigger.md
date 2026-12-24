- **INV-STORE-audit-hash-version-trigger** On PostgreSQL `audit_events` carries the
  `trg_audit_events_hash_version` trigger (`EnsureAuditHashVersionTrigger`, run by every
  migration, ENABLE ALWAYS): an INSERT of a row whose `hash_version` is NULL fails with
  `check_violation` when the row before it by id carries a version, so a binary older than
  schema epoch 15 that is still running cannot append a row verification reads as BROKEN.
  NULL rows before the first versioned row (pre-upgrade rows, and a restore loading them in
  id order) are allowed; every append path of this binary stamps a version. SQLite installs
  nothing (one process).
  Why: #6027 (Introduced by #5962, found by SUPERFAN-1224). The epoch-15 floor only refuses
  a start; an already running N-1 replica kept appending NULL rows after version 3 rows,
  a break that cannot be repaired in place.
  Guard: `TestAuditHashVersion_OlderReplicaNullRowAfterV3Refused_Postgres` (`internal/storage`),
  `TestAuditHashVersionTrigger_OlderReplicaAppendFailsClosed_Postgres` and
  `TestAuditHashVersionTrigger_LegacyRowsAndRestoreOrderAllowed_Postgres` (`internal/storage/store`),
  `TestPGTriggerInstallers_ConvergeToEnableAlways_Postgres` (registry entry),
  `TestMixedVersion_RollingUpgrade_Postgres` (`scripts/e2e`, a real v0.96.3 replica).
