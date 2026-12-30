### Security
- **A retention purge after a segment restart keeps the verdict, online and offline (#6099).**
  The purge plan stops before a closed segment it would cut into, removes a closed segment
  together with its genesis row whole, and a purged break of a closed segment no longer
  outlives the restart that closed it, in both `internal/core` and offline `verify-audit`
  (`planAuditPurge`, `purgedBreakInForce`). A purged break of the current segment stays
  BROKEN. Guarded by `TestPurgeRestarted_*` on SQLite and PostgreSQL.
- **A removed, garbled or discontinued verification state is no longer read as an unfinished
  segment restart (#6098).** Such a state is a discontinuity: neither verifier names
  `restart-chain --resume-seal` any more, the purge and key-change guard still refuses under
  the discontinuity's name, and `--resume-seal` refuses over it. A resume also refuses when the
  high-water mark or a checkpoint signed under the current seal list certifies more events or a
  later head than the chain now holds, so a truncated tail is never re-certified. Offline
  `verify-audit` reads a missing state row as deleted when a restart completion event shows one
  was saved. An older state row put back over a completed restart stays resumable. Guarded by
  `TestRestartResume_StateDiscontinuity_NotUnfinished` and `TestRestartResume_TruncatedTail_Refused`.
- **Closed-segment notice and restarted verify response (#6100).** Any malformed seal line now
  gives the "cannot be authenticated" closed-segment notice, and `GET /api/v1/audit/verify` on a
  restarted chain carries `reason` as well as `state_reason`. Guarded by
  `TestAuditIntegrityNotice_Malformed*` and `TestAuditVerifyResponse_RestartedCarriesStateReasonAndReason`.
