### Internal
- **The state-map overrides loader now rejects a duplicate (kind,id) row.** `statemap.LoadOverrides` kept the later of two rows for the same key without a word; it now returns an error naming the key and both line numbers. Guarded by `TestLoadOverrides_DuplicateKeyRejectedNamingBothLines`.
