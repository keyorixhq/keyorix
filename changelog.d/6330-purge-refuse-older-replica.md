### Changed

- Every server replica now registers itself in a new `server_replicas` table (schema epoch 22) and refreshes it every 15 seconds. The audit purge (`POST /api/v1/admin/jobs/purge-audit-logs`) answers 409 and deletes nothing while another replica seen in the last 60 seconds runs an older build, and refuses when the registry cannot be read. Replicas from before this release are not in the registry, so stop them yourself before the first purge after upgrading (`docs/upgrading.d/replica-registry.md`) (#6330).
