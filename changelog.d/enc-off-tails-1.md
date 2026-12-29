### Changed

- Documentation for `storage.encryption.insecure_disable_encryption_at_rest` now says that plaintext storage with `storage.encryption.enabled` false is for development and tests only and that the server starts in that state only with the key set; a test pins the warning the server logs for a leftover opt-out next to `enabled: true`. ENC-OFF-TAILS-1.
