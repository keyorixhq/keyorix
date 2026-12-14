### Documentation
- **Known limitation: notification channel URLs saved while encryption was off.** `docs/operator/known-limitations.md` now says that such a row stays plaintext in `notification_channels.url_enc` through `admin encryption upgrade-aad` (which does not touch that table), that the server's start-up backfill with encryption on or a DEK rotation encrypts it, and how to check with one query on SQLite and on PostgreSQL. The same page and two code comments no longer name the removed `ensureSaltExists`; they point at the password key provider's first-run salt creation.

### Testing
- **The `CopyFile` exemption of the key-material-writer guard is now checked.** `TestCopyFileExemption_NoNonTestCaller` (`internal/keyfiles`) fails when a non-test file references `encryptionops.CopyFile`, or when the helper is deleted or moved into a test file, so the exemption's reason ("no non-test caller") cannot go stale unnoticed.
