### Fixed
- **Purging old secret versions on PostgreSQL now reports the version it really kept.** If another replica rotated the secret while the purge was running, the `secret.old_versions_purged` audit row and the `current_version` in the API answer named the version read before the rotation, although the purge had kept the newer one. Both now use the version the removal itself kept.
