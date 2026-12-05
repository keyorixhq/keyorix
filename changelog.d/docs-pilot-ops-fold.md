### Documentation

- Pilot guide (`docs/operations/pilot-install.md`, section 10): rolling back with an older binary can be refused on DEK rotation protocol 3 (ADR-126) whatever the flags, so restore into a fresh target; on SQLite `--allow-rollback` is needed only if the restore refuses with the `BEHIND this host's own last known state` message, because the audit witness advances only on certified checkpoints. Links the v0.97.0 to main upgrade drill for the evidence.
- `QUICK_START.md`: `keyorix secret get --ref` always reads the value (and is audited as `secret.read`), while `secret get --id` is metadata only unless `--show-value` is given.
- `docs/operator/known-limitations.md`: the "No command reverses a DEK rotation" workaround names the restore command and links the key-rotation runbook section 6.
