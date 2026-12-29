- **INV-CORE-audit-deployment-minted-atomically** The audit deployment id is minted only by the
  server's first start after the upgrade (`BindAuditDeployment`, wired by `wireAuditDeployment`),
  in ONE transaction with the in-chain `system.audit_deployment_bound` marker and, when keyed, a
  checkpoint and high-water mark signed under the id, the retention anchor re-signed under it and
  the verification state re-saved under it (the anchor by a compare-and-set against the value read
  before the mint, and with no anchor to re-sign the anchor row must still be as read, so a retention
  purge that stores a newer or a first anchor meanwhile makes the mint retry, never lose the purge's
  anchor): a failure at any step leaves the install fully unbound,
  and the next start mints again. Every later start, every replica and every offline admin command
  only adopts the stored id, and a process that has not adopted one yet first holds the row to the
  id the newest in-chain marker names: a row that differs leaves the seal binding untrusted
  (`auditDeploymentMarkerProblem`). The row insert is `INSERT ... ON CONFLICT DO NOTHING` under
  `WithAuditCheckpointLock`, so two replicas mint one id and the loser reads it back; a unique
  violation is never caught. A mint refuses (logs, stays unbound) when an artifact it would
  re-sign does not authenticate now, so a tamper is never laundered into v3. Every historic binding
  of a seal-list prefix (`boundSealBindingOf`, `anchorSealBindingOf`) carries the bound id, so the
  v3 artifacts written since the binding keep authenticating under the seals that follow them.
  Why: #5291, ADR-127; before DEPLOYBIND-3 nothing minted the id and `PlanRestart` refused every
  server-written trail as not bound. Guard: `TestBindAuditDeployment_MintsOnceAndVerifies`,
  `TestBindAuditDeployment_PreBindStateRowResaved`, `TestBindAuditDeployment_CrashBetweenSteps`,
  `TestBindAuditDeployment_ReplicasMintOneID` (two independent connections),
  `TestBindAuditDeployment_RefusesTamperedArtifacts`,
  `TestBindAuditDeployment_RowReplacedBeforeFirstAdoption`,
  `TestBindAuditDeployment_AnchorMovedEveryAttemptRefuses` (audit_deployment_mint_test.go),
  `TestBindAuditDeployment_PurgeMovesAnchorDuringMint`,
  `TestBindAuditDeployment_FirstPurgeDuringMintNoPriorAnchor` (audit_deployment_mint_purge_test.go) and
  `TestHistoricBinding_*` (audit_deployment_historic_binding_test.go), each on SQLite and Postgres;
  `scripts/drills/restart-chain.sh` with the real binaries.
