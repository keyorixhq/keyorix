### Fixed

- storage: `SetupToken.ExpiresAt` and `ConsumedAt` are now normalised to UTC on write (as `CreatedAt` already was). Handed a time in a fixed zone with a custom name, SQLite stored text its driver could not read back, so `GetSetupTokenByHash` failed while PostgreSQL returned the row. Not reachable through the API (core passes UTC); closes a storage-interface divergence (KFZ-2026-204).
