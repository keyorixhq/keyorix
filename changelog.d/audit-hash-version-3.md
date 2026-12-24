### Security

- The audit hash chain now covers `machine_identity_id` (ADR-029 amendment "hash version 3"). Every new audit row carries `hash_version` 3, and its entry hash includes the machine actor, so swapping or nulling it is reported as BROKEN by `verify-audit` and `keyorix-auditverify`. Rows written before the upgrade keep `hash_version` NULL and verify as before. A row with an unknown `hash_version`, or a NULL row after a versioned one, reads BROKEN.

### Changed

- Schema epoch 15, floor 15: the upgrade adds `audit_events.hash_version` (nullable, no backfill, no table rewrite). A server older than epoch 15 refuses to start on the upgraded database, and one already running fails closed on PostgreSQL (#6027); replace every old replica; see `docs/upgrading.d/audit-hash-version-3.md`.
