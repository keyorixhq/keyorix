- **INV-CORE-session-insert-audited** Every production session insert commits in
  ONE `withAuditedMutation` with the audit rows naming it: the logins through
  `insertAuditedSession` (`mintAuditedLoginSession`,
  `mintAuditedSecondFactorSession`), StartImpersonation through
  `createImpersonationSession`, the setup-token consume and the invitation
  accept's sign-in inside their own transaction. The non-transactional insert
  (`createSession`, under `mintSessionWith` / `mintSession`) writes no audit row
  and is reachable from no exported function: its tests drive the read-back rule
  of INV-CORE-session-delivered-or-absent through it. Why: a session minted
  outside the audited transaction is a live credential whose only audit trace is
  a best-effort row written after delivery (#4718; the invitation accept's
  sign-in was such a gap until AUDIT-INVENTORY-REPRO-1, and `mintLoginSession`,
  the wrapper it used, lingered without a caller until MINT-TAILS-1). Guard:
  `guards/TestSessionInserts_AuditedOrUnreachable` (derived from the code: every
  `CreateSession` call in the repository's non-test Go files outside a
  `withAuditedMutation` callback or a forwarding `CreateSession` method marks its
  function, closed over references in the package; an exported function, `main`
  or `init` in that set fails), red on planted inserts in
  `TestSessionInserts_GuardFiresOnPlantedViolations` and in a copy of
  internal/core in `TestSessionInserts_GuardFiresOnPlantedRawInsertInCopyOfCore`.
  **Not covered**: `RotateSession` (the refresh rotation, commit-aware through
  `sessionWriteLanded`, audited separately); a raw insert reached only through an
  interface method or a func value built in another package; that a
  `withAuditedMutation` callback actually writes its rows (the login audit tests
  prove that).
