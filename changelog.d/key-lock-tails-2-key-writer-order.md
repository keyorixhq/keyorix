### Fixed
- **`auth-encryption enable` refused by the key lock no longer leaves an empty database file.**
  It opened the database, which creates a SQLite file, before it took the exclusive key lock.
  A forced enable that the lock refused therefore left an empty live database behind, and a
  restore holding that lock then stopped with its journal kept instead of completing. Enable
  now takes the key lock first and opens the database only after that.

### Changed
- **The other encryption key commands also read a streamed master passphrase before they take
  the database lock (ADMIN-ORDER-TAILS-2).** `admin encryption init`, `rotate` and
  `rotate --dry-run`, `upgrade-aad` and `upgrade-aad --dry-run`, `fix-perms`, `migrate-provider`
  (current and target passphrase) and `auth-encryption enable`, `rotate` and `migrate` now do
  what `rotate-kek` already did. Each refuses a missing `--confirm`, a disabled or remote store
  or a missing `--to-type` before it reads the passphrase
  (`TestResolvePassphrase_RefusesBeforeReadingTheSource`, internal/encryptionops). Guarded by
  `TestAdminCommands_ReadStdinPassphraseBeforeDatabaseLock` (server/admin).
