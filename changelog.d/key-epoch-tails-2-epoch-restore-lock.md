### Security
- **A database without a DEK epoch no longer records a wrong DEK as its epoch.** When a
  database had no `dek.epoch` row and no encrypted secret version (for example one whose only
  encrypted rows are tokens or MFA secrets), the first server to start recorded whatever DEK it
  had loaded. It now checks that its DEK decrypts an encrypted row of every table that holds
  one, and refuses to start otherwise. Secret versions written while encryption was disabled no
  longer hide older encrypted ones from this check. SQLite and PostgreSQL alike.
- **`admin restore` now holds the key-directory lock until its journal is written.** A key
  writer run with `--force` (`admin encryption init`, `auth-encryption enable`) skipped the
  database lock a restore held, and could not yet see the restore journal, so it could generate
  a new DEK and salt in the key directory the restore was about to fill. Such a writer is now
  refused, and `admin restore --force` is refused while a live server or another key operation
  holds the key directory, as the key writers already were. The refused writer leaves no file
  behind, so the restore completes. A restore refused before it writes
  anything leaves the target unchanged except for an empty `dek.lock` (and the key directory
  holding it, if the restore created it), as every other key command leaves.
