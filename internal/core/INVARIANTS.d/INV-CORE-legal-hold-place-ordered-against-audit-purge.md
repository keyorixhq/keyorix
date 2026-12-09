- **INV-CORE-legal-hold-place-ordered-against-audit-purge** A legal-hold placement commits
  even when its audit row is refused (the row is owed, INV-CORE-revocation-audit-owed), and the
  audit-log retention purge (`PurgeAuditLogs`) never deletes rows across a hold's placement:
  `PlaceLegalHold` and the purge each take the in-transaction named lock `legalHoldLockKey`
  (`"legal-hold"`) as the first statement of their transaction, and the purge reads the hold only
  after it. On PostgreSQL (READ COMMITTED) that lock is the only ordering: a purge that has already
  checked commits before the placement can, and one that has not waits for the placement's commit
  and then sees the hold. On SQLite every write transaction is `BEGIN IMMEDIATE`, which orders them
  already; the lock is a no-op there. Lifting a hold stays fail closed
  (INV-CORE-security-mutation-audit-same-tx) and takes no lock (a purge that reads a hold being
  lifted only refuses one more time). Why: AUDIT-OUTAGE-LEGALHOLD-1 (ask
  audit-outage-policy-1-legal-hold-place (a)); the audit-log purge commits when its own row is
  refused (`TestPurgeAuditLogs_RefusedPurgeRowStillLeavesSignedReAnchor`), so a hold that could not
  be placed during an audit outage left nothing able to stop it, and on PostgreSQL a hold committed
  between the purge's check and its delete went unseen. Guard:
  `TestPlaceLegalHold_AuditOutage_HoldCommitsRowOwedAndPurgeStopped` (hold commits, row pending, purge
  refused, lift under outage refused and the hold stays, backfill writes the row once),
  `TestPlaceLegalHold_ConcurrentPurgeThatCheckedFirst_CommitsBeforeTheHold`,
  `TestPlaceLegalHold_ConcurrentPurgeAfterTheInsert_SeesTheHold` (two replicas; SQLite always,
  PostgreSQL pg-gated and red without the lock). Not covered: the other purges (soft-delete purge,
  data retention, login-attempt prune) check the hold through `legalHoldGuard` outside their own
  transaction and do not take this lock.
