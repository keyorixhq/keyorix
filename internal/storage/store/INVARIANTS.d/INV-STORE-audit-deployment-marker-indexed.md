- **INV-STORE-audit-deployment-marker-indexed** The start-up read of the newest audit
  deployment binding markers (`GetAuditLogs` with `Action = AuditDeploymentBoundEvent`, from
  internal/core `auditDeploymentMarkerProblem`) is served by the partial index
  `idx_audit_events_deployment_bound` and reads no other audit row, on SQLite and Postgres.
  The filter writes a type in `partialIndexedAuditEventTypes` as the literal the index
  predicate holds (`auditEventTypeLiteral`): a bound parameter cannot match a partial index
  (SQLite plans before binding; a Postgres generic plan cannot prove the predicate). Why:
  without it every start walked `idx_audit_events_event_time_id` over the whole trail
  (EDGE-BOOT-FIX-1: 14 s to healthy at 838k rows on a slow disk, 2.9 s for the read alone at
  800k on NVMe). Guard: `TestAuditDeploymentMarkerRead_UsesItsIndex_SQLite` / `_Postgres`
  (pg-gated; EXPLAIN of the statement as sent, bind values bound, Postgres under
  `force_generic_plan`), `TestPartialIndexedAuditEventTypes_PredicateMatchesIndex`, internal/core
  `TestAuditDeploymentBoundEvent_MatchesItsStoreIndex`.
