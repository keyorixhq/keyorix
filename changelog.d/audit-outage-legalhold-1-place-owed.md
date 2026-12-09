### Security

- Placing a legal hold (`POST /api/v1/legal-hold`) is no longer blocked when the audit log is unavailable: the hold takes effect and its `data.legal_hold_placed` row is recorded as owed and written by the audit backfill. Previously the request answered 503 `audit_unavailable` and placed no hold, while the audit-log retention purge kept deleting. Lifting a hold still fails closed (AUDIT-OUTAGE-LEGALHOLD-1).
- On PostgreSQL, a legal hold placed while an audit-log retention purge was running on another replica could commit between the purge's hold check and its delete, and the purge then went on deleting. Placement and the purge now take the same in-transaction lock, so the purge either sees the hold or finishes before the hold is placed.

### Testing

- `TestPlaceLegalHold_AuditOutage_HoldCommitsRowOwedAndPurgeStopped`, `TestPlaceLegalHold_ConcurrentPurgeThatCheckedFirst_CommitsBeforeTheHold` and `TestPlaceLegalHold_ConcurrentPurgeAfterTheInsert_SeesTheHold` (SQLite and PostgreSQL). Placement also joins the owed-audit matrix (`TestRevocationAudit_EffectCommitsAndRowIsOwedNeverLost`) and the faultops owed sweep (`TestOwedAuditOracle_SweepEveryScopedOp`).
