### Security
- **Audit artifacts can be bound to a deployment (#5291, dormant).** Checkpoint signatures, the high-water mark, the retention anchor, the verification state row and exported anchors gain a v3 form that names a deployment id, so two deployments sharing key files no longer authenticate each other's artifacts once an id is minted (DEPLOYBIND-2). Nothing mints an id yet; v1/v2 data verifies as before.

### Added
- **`keyorix-server admin verify-audit --deployment-id`.** Pins the deployment the trail must be bound to; without it the id is read from the database and reported as unpinned. A trail carrying the `system.audit_deployment_bound` marker reads BROKEN for an artifact of another deployment or one from before the binding; an unbound trail gets a not_proven line. `export-checkpoint` writes `deployment_id` when the database holds one. Guarded by INV-AUDITVERIFY-deployment-bound.

### Testing
- **Deployment binding cases on SQLite and Postgres.** Two deployments with the same key and crossed anchors, a v2 checkpoint replayed after the marker, a pre-v3 anchor (warning only), unreadable marker, missing or foreign id row, and the server's own readers (`TestDeploymentBinding_*`, `TestDeploymentMarker_*`, `TestAuditDeploymentBinding_*`); exact-byte parity of the v3 forms between `internal/core` and `internal/auditverify`.
