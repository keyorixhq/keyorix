### Fixed
- **`auth-encryption enable` refused by the key lock no longer leaves an empty database file.**
  It opened the database, which creates a SQLite file, before it took the exclusive key lock.
  A forced enable that the lock refused therefore left an empty live database behind, and a
  restore holding that lock then stopped with its journal kept instead of completing. Enable
  now takes the key lock first and opens the database only after that.
