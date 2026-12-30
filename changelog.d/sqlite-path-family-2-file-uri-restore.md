### Fixed
- **`admin restore` now works with a `storage.database.path` written as a `file:` URI.** With
  `file:/data/k.db` (no `?`) restore used the raw string: it staged and renamed the database
  under a directory named `file:` and the server never opened it. Restore now restores into the
  file the server opens. A URI that carries a `?` query is still refused, as a plain path with a
  `?` is, and an in-memory path (`:memory:`, `file::memory:`) is now refused with a message
  instead of running on and leaving a restore journal that stops the server from starting.
- **A `file:` URI with an absolute path in the config file is no longer joined to the config
  directory.** `file:/data/k.db` was read as `<config dir>/file:/data/k.db`, so the server
  opened a different database than the one named. It is kept as written; a relative `file:` URI
  is anchored as before. If a database still exists at the old `<config dir>/file:...` place,
  loading the config now fails and names both paths instead of starting on an empty database;
  move the data or point the setting at the old path (`docs/UPGRADING.md`, section "6zzzzzf. SQLite `storage.database.path` written as an absolute `file:` URI").
- **The interrupted-restore journal check and the rollback-protection witness follow the
  database file a `file:` URI names**, so the server, `admin verify-audit`, `admin audit
  accept-loss`, `admin audit repair-row` and `admin restore` look in the same directory. Before,
  a journal left by an interrupted restore did not stop the server, and restore did not see the
  witness and restored an older archive without `--allow-rollback`. The backup free-space
  estimate also sizes the resolved file.
- **The recovery-sheet, `admin tls` and private-CA root-key export checks protect the real
  database directory** when the path is a `file:` URI; they used `file:/data` as the directory
  and let a sheet or export be written beside the database.
