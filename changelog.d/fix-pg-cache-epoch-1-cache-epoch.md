### Fixed

- `migratecheck table-sums` and the SQLite-to-PostgreSQL drill no longer report `secret_versions` as different after a restore of an instance whose DEK was rotated: `secret_versions.cache_epoch`, like `secret_nodes.cache_epoch`, is a read-cache stamp that a restore starts at 0, and is now listed as not carried over (`--strict` still compares it). The ciphertext columns are still compared. Fixes #4923.
