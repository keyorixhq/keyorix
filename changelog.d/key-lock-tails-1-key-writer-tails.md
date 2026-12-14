### Fixed
- **`keyorix auth-encryption enable` takes the exclusive key lock before it writes any key.**
  It used to create the salt and the DEK first and take only a shared lock afterwards, so a
  running server, a concurrent key change or a restore in progress was noticed only once the
  new keys existed. It now locks the key directory as `admin init` does, and both commands
  re-check for an unfinished restore under the lock, right before the keys are created.
- **`generate-secrets` / `admin init` no longer keep a secret file that a power loss emptied.**
  The master password, tokens, admin password and TLS key are written to a staging file and
  linked into place (an existing file is never overwritten); an empty file left by an older
  release is replaced instead of being kept and then refused by the server.
- **On SQLite, the DEK-epoch refusal names a moved-aside pending DEK.** When a key directory
  holds a `dek.key.unbound-pending-<time>` file and the database's rows are not under
  `dek.key`, the start-up error now lists that file so the operator knows which DEK the rows
  may be under.

### Testing
- The restore-journal key-writer guard now also covers `server/admin`
  (`TestServerAdminKeyWriters_ReachRestoreJournalRefusal`), and the "no caller" exemption of
  `encryptionops.CopyFile` is checked (`TestUncalledWriterExemptions_HaveNoCaller`). Both are
  report-only on pull requests until their first green nightly run.
