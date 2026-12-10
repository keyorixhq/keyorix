### Documentation
- **The known-limitations and pilot-runbook-gaps pages no longer say the Helm chart has no persistent volume for published audit anchors.** The chart has it: `audit.anchorPublication.enabled` (default `false`) renders a dedicated claim or uses `existingClaim`, mounts it at `audit.anchorPublication.mountPath` and sets `audit.anchor_publication.dir`.
