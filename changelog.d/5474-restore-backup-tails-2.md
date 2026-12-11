### Added
- **`admin backup --require-valid-chain`.** `admin backup` now runs the `verify-audit` walk over
  the source database before it writes the archive and prints the verdict. By default a BROKEN
  chain is a warning on stderr and the backup is still taken (exit 0, unchanged outcome);
  with `--require-valid-chain` the backup is refused (exit 1, no archive) unless the verdict is
  VALID. See `docs/operator/backup-restore-scale.md`.

### Fixed
- **Restore of an archive whose audit table a purge emptied no longer reads BROKEN.** Every
  restore now moves the `audit_events` id past the archive's retention anchor, not only one with
  `--allow-rollback`, when the archive's anchor is signed with its checkpoint key; before, the
  restore's own events started at #1, below the anchor (#5292).
- **A restore into an unreachable PostgreSQL target stops at the rollback check.** The audit
  reads of the target returned "no audit trail" when the database could not be opened; they now
  return the error (NOV-3 P02), so such a restore is now refused at the rollback check instead
  of failing later at migration.

### Testing
- A live-PostgreSQL `admin backup` with a piped `--passphrase-stdin` is now pinned by a test
  (#5315, fixed in #5393).
