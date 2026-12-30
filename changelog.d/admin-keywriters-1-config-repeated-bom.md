### Fixed
- **A config file that starts with more than one UTF-8 byte-order mark is now refused.** `config.Load`, `ExplicitlySetPaths` and `SaveFields` check the file before decoding it and refuse it with an error that names the file. `SaveFields` leaves the file untouched. To fix such a file, remove the extra marks (save it as UTF-8 without BOM). A file with a single leading mark still loads. Guarded by `TestConfigReaders_RefuseRepeatedLeadingBOM` and `TestConfigFileReads_RefuseRepeatedLeadingBOM` (`internal/config`).

### Testing
- **`admin encryption cleanup-old-keys` refusal under the locks is pinned.** `TestCleanupOldKeys_JournalAppearingBeforeTheLocksRemovesNothing` writes an `admin restore` journal once both locks are held and asserts that nothing is shredded and that the refusal is audited. The static key-writer guard cannot see that second check.
