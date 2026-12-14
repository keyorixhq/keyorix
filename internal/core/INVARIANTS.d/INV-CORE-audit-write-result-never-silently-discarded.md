- **INV-CORE-audit-write-result-never-silently-discarded** A core-family call of
  `writeAuditEventFull` or `writeAuditEventDiff` (the non-transactional writers, whose bool is
  the only signal of a refused row) never discards that bool, unless the line above the call
  carries `// audit-best-effort: <reason>` saying why its row may be lost without failing the
  operation (a summary of per-item rows that each commit with their item, a refusal or detection
  that commits nothing, or a read-path record), or the function is in code another session owns
  and has a row in `internal/core/guards/testdata/audit_bare_write_owned.d/`. A row that records a committed security change is written in the change's own
  transaction instead (`withAuditedMutation`, `runOwedAuditMutation`,
  `withAuditedOrOwedMutation`). Why: #4718 — a recovery-code re-authentication committed MFA
  disable / recovery-set replacement and reported success with its `mfa.reauth_verified` row
  refused, and a session-reuse family revocation lost its `auth.session_reuse_detected` row; the
  post-commit discard guard saw neither because the commit ran through a helper.
  Guard: `internal/core/guards/audit_bare_write_guard_test.go` `TestAuditBareWriteGuard`
  (commit-blind; a marker with no reason or no bare call below it, and an owned row whose
  function no longer discards, fail too), `TestAuditBareWriteGuard_CatchesMutants`;
  sites: `TestRecoveryReauth_RefusedReauthRowRollsBackTheChange`,
  `TestRefreshSession_ReuseRowRefusedIsOwedAndTheFamilyStillRevoked`.
