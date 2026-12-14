### Security
- **A database without a DEK epoch no longer records a wrong DEK as its epoch.** When a
  database had no `dek.epoch` row and no encrypted secret version (for example one whose only
  encrypted rows are tokens or MFA secrets), the first server to start recorded whatever DEK it
  had loaded. It now checks that its DEK decrypts an encrypted row of every table that holds
  one, and refuses to start otherwise. Secret versions written while encryption was disabled no
  longer hide older encrypted ones from this check. SQLite and PostgreSQL alike.
