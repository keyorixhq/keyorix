### Fixed
- **Creating a folder or environment while its project is being deleted now answers 404, not 500.** `POST /api/v1/folders` and the environment create returned an untyped error when the project was deleted between the insert and the live-project re-check; both now return the same typed not-found error as secret create.

### Added
- **An on-demand audit checkpoint now records who asked for it.** `POST /api/v1/audit/checkpoint` and gRPC `AuditService.WriteAuditCheckpoint` write an `audit.checkpoint_written` row with the caller, after the signed checkpoint is committed. The background scheduler's checkpoints write no such row.
