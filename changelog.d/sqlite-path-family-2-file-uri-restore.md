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
  is anchored as before.
- **The recovery-sheet, `admin tls` and private-CA root-key export checks protect the real
  database directory** when the path is a `file:` URI; they used `file:/data` as the directory
  and let a sheet or export be written beside the database.
