- **INV-CORE-audit-deployment-id-taken-at-commit** Nothing in the server is signed under a deployment
  id that never committed. The mint (`mintAuditDeploymentLocked`) signs its checkpoint, high-water
  mark, re-signed retention anchor and verification state under the candidate id explicitly
  (`sealBindingUnder`, `signCheckpointUnder`, `signedAuditRetentionAnchorValueUnder`,
  `commitAuditCheckpointWith`'s `bind`), and the process takes the id (`auditDeploymentID`) only when
  the transaction has committed, or when a lost acknowledgement is proven to have hidden a commit (the
  id row reads back as the candidate). Until then every other signer and reader of the binding in the
  process, such as a retention purge (which does not take the checkpoint lock), works unbound, so a
  mint that fails or loses its compare-and-set leaves no artifact under its id. `auditSealMu` is held
  from the transaction's last statement until the process takes the id or stays unbound, so a purge
  that the marker append held back on PostgreSQL and that runs the moment the mint commits waits, then
  authenticates and signs the anchor under the committed id, never under the binding before it. The
  compare-and-set on the stored anchor (INV-CORE-audit-deployment-minted-atomically) is unchanged.
  Why: AUDIT-DEPLOYBIND-TAILS-1 leftover L2: `setAuditDeploymentID` ran before the commit, so a purge
  in that window signed a v3 anchor under an id that then rolled back and the trail read BROKEN after
  the upgrade. Guard: `TestBindAuditDeployment_SameProcessPurgeInMintWindow` (purge in the window,
  then the mint loses the compare-and-set or fails; SQLite and Postgres) and
  `TestBindAuditDeployment_PurgeHeldBackByMintCommit` (Postgres, purge released by the commit)
  (audit_deployment_mint_window_test.go).
