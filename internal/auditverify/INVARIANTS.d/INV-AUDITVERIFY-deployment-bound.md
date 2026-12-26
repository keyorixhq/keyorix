- **INV-AUDITVERIFY-deployment-bound** Once the chain holds a `system.audit_deployment_bound`
  marker (#5291), or a purge removed it and the authenticated retention anchor is v3, the
  trail is bound to that deployment id: every signed artifact must authenticate in its v3
  form under that id (`checkpointCanonical` and `internal/core.checkpointCanonicalSealed`
  byte-identical). A newest checkpoint, high-water mark or verification state row that is
  not v3 under the id is BROKEN (a downgrade); one under another id is BROKEN; an unreadable
  marker, a missing `audit_deployment_id` row or one naming another id is BROKEN; a v3
  artifact or anchor on an unbound trail is BROKEN; `--deployment-id` that differs from the
  bound id, or is given for an unbound trail, is BROKEN. Expected id: the flag, else the
  database row (reported "unpinned" in not_proven). An external anchor without
  `deployment_id` on a bound trail is cross-checked in its own form with a not_proven
  warning and never counts as a signed trace. Without the marker v1/v2 verify as before, with
  a not_proven line "not bound to a deployment". Reasons name ids only by
  `DeploymentFingerprint`. Why: #5291, two deployments that share the key files
  authenticated each other's checkpoints and anchors. Guard: `TestDeploymentBinding_*`
  (deployment_binding_test.go, SQLite and Postgres), `TestDeploymentMarker_*` (pre-binding
  APIs only, VALID on the verifier before #5291), `TestDeploymentV3_*` (exact bytes),
  `TestAuditDeploymentBinding_*`, `TestCheckpointCanonicalV3_ExactByteFormat`,
  `TestAuditRetentionAnchorCanonicalV3_ExactByteFormat`,
  `TestAuditHighWaterV3_ExactByteFormatAndRoundTrip` (`internal/core`). The server's
  first start after the upgrade mints the id (INV-CORE-audit-deployment-minted-atomically).
  **Not covered**: restore does not yet compare a bundle's id with the target's.
