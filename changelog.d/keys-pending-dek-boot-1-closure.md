### Testing

- **Pending-DEK refusal guarded at the unit level with the real boot's metadata rows.** `TestStart_OtherDatabaseKeepsCommittedRotationPendingDEK` now also starts against a database that holds only the `system_metadata` rows a server boot writes before key initialisation (`schema_epoch`, `schema_min_compatible_epoch`, `service_accounts_purge_v1`, `key_dir_lock.mode`) and requires the `ErrPendingDEKWithoutDEKEpoch` refusal with `dek.key.pending` left in place. The security closure rows for FABLE-INFOSEC-KEYS-1 F1 and #6101 now record the landed fix (#6127). No behaviour change.
