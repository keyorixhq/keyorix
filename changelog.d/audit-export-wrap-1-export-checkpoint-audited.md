### Security
- **`keyorix-server admin audit export-checkpoint` writes the export file only after its audit record.** `admin.audit_checkpoint_exported` is now written before the signed chain head leaves the database. If the audit log refuses it, no file is written and the command fails, instead of printing a note and exiting 0. A `--output` that already exists is refused before any row is written. It was the last admin command whose success row was written best effort.
- **A published audit anchor names its timestamping provider as `scheme://host` only.** The anchor directory (`audit.anchor_publication.dir`) now redacts the provider at the file boundary, as `admin audit export-checkpoint` already did. Publication only ever handles checkpoints whose provider is already redacted, so no anchor written so far is affected; this stops a future code path from copying the userinfo or query token of a checkpoint anchored before the redaction.

### Testing
- New tests: `TestExportCheckpoint_AuditOutage_WritesNoFile` (SQLite, PostgreSQL twin under `KEYORIX_TEST_PG_DSN`) and `TestPublishAuditAnchor_LegacyProviderRedacted`.
