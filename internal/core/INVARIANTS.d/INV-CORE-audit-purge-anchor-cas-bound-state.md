- **INV-CORE-audit-purge-anchor-cas-bound-state** A retention purge never stores a retention anchor
  signed under a binding other than the deployment id the database holds at that moment. After
  `DeleteAuditLogsBefore`, under the lock a mint's marker append takes (PostgreSQL's audit-chain
  advisory lock; SQLite's write lock, held from `BEGIN IMMEDIATE`), `PurgeAuditLogs` re-reads the
  `audit_deployment_id` row through its transaction (`purgeAnchorBindingMoved`, a compare-and-set
  against the bound state). If the row names another id than the process is bound to, the attempt
  rolls back with `errPurgeDeploymentBound` and the purge starts over; the retry's `loadAuditSeals`
  adopts the id and the anchor is signed bound. A mint that commits after the purge finds the anchor
  moved and binds again over it (INV-CORE-audit-deployment-minted-atomically), so the two orders
  both end bound. A missing row never refuses (the offline verifier reports it). Why:
  AUDIT-DEPLOYBIND-TAILS-2 leftover L1: an unbound replica's purge overwrote the minting replica's
  v3 anchor with an unbound one after the marker, and the trail read BROKEN until the next re-sign.
  Guard: `TestPurgeAuditLogs_ReplicaMintBetweenSealLoadAndAnchor` (SQLite and PostgreSQL),
  `TestPurgeAuditLogs_ReplicaMintInsidePurgeTransactionPostgres` (forced B-check, A-check, A-act,
  B-act with the GUARD-5 driver) and `TestPurgeAuditLogs_ReplicaPurgeHeldBackByOtherReplicasMintPostgres`
  (purge released by the other replica's commit), all with independent `*gorm.DB` replicas
  (audit_purge_anchor_cas_test.go); the in-process case (purge between the mint's commit and
  `settle`) is `TestBindAuditDeployment_PurgeStartsBetweenCommitAndSettle`
  (audit_deployment_mint_settle_test.go).
