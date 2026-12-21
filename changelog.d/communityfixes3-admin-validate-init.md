### Added
- **`keyorix-server admin validate --posture` now warns about five more settings,** each with a one-line fix: a password policy floor below 12 characters (or common-password rejection off), `environment: development` (localhost CORS), a listener bound to a non-loopback address, `audit_durability: standard` (or the deprecated `insecure_audit_skip_durable_sync`), and long session lifetimes (`access_ttl` over 24h, no `absolute_ttl` ceiling, or one over 7 days). They are warnings only and never change the exit code.

### Changed
- **`keyorix-server admin init` next steps now say that `admin recover-admin` cannot be used until `admin recovery-key rotate` has created the recovery key.** `admin init` itself does not create the key because that needs the database.
