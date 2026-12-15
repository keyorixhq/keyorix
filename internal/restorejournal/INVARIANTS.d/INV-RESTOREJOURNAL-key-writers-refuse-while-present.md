- **INV-RESTOREJOURNAL-key-writers-refuse-while-present** Every admin command that writes a key
  file or promotes `dek.key.pending` refuses with `RefuseIfPresent`'s operator message (naming
  `admin restore --recover`) while an interrupted-restore journal exists, before any DEK-rotation
  crash recovery or key generation: `openKeyWriter` and `openAuthKeyWriter` (`encryption
  auth-encryption rotate` and `migrate`, since #5306) under their exclusive key lock, through
  their one shared start `lockKeyDirForWrite`; `initLocalKeyOpService` with createKeys
  (`internal/encryptionops/dek.go`) and `encryption auth-encryption enable`
  (KEY-RESTORE-JOURNAL-1) before they may generate keys; both take the exclusive key lock before
  they open the database, so one refused by the lock leaves no database file behind
  (`TestKeyCreators_RefusedKeyLockLeavesNoDatabaseFile`, KEY-LOCK-TAILS-2 item 1). Every key
  writer opens the database only after `lockKeyDirForWrite`, so one refused by the lock or the
  journal creates no SQLite file where restore moved the live database aside
  (`TestKeyWriters_RefusedBeforeOpeningTheDatabase`, AUTH-ENCRYPTION-JOURNAL-1; auth rotate and
  migrate opened it first until then); `encryption auth-encryption enable` re-checks the journal
  under the key lock before it opens the database
  (`TestAuthEnable_RefusesJournalThatAppearsBeforeTheDatabaseOpen`). `admin encryption clear-stale-salt-pending` removes
  `kek.salt.pending` only after a second `RefuseIfPresent` under both its locks: restore takes
  the database lock alone, so a forced restore can stage the archive's salt beside it
  (`TestClearStaleSaltPending_RefusesRestoreJournalThatAppearsUnderTheLocks`). Why: a restore stages the archive's
  `dek.key.pending`; the crash recovery would promote it into the DEK and the command would then
  write under keys `--recover` is about to replace or undo, and a generated salt and DEK would
  complete a half-installed set with keys that never wrapped its data. Guard:
  `internal/encryptionops/auth_key_writer_restore_journal_test.go` (rotate and migrate, with the
  key files present and with only `dek.key.pending`), `TestKeyWriters_RefuseBesideRestoreJournal`
  (every encryptionops key writer, key files byte-identical), the static
  `TestKeyWriters_ReachRestoreJournalRefusal` (in `internal/encryptionops`, an unclassified
  key-directory handle, or a listed key-writing method or secure file write not preceded by a
  call reaching `RefuseIfPresent`, fails), `TestServerAdminKeyWriters_ReachRestoreJournalRefusal`
  (the same rules over server/admin, where a call into an encryptionops writer counts as reaching
  the refusal, an exempt helper's callers are checked, and a reader must call
  `requireKeyFilesPresent(In)` before `Initialize`; KEY-LOCK-TAILS-1 item 4),
  `TestKeyCreators_RefuseRestoreJournalThatAppearsBeforeKeyCreation` (init and enable re-check the
  journal under the exclusive key lock right before `Initialize`, KEY-LOCK-TAILS-1 item 1),
  `server/admin/restore_keyset_journal_interaction_test.go`. Before its journal exists a restore
  is seen through the key lock instead: `admin restore` takes the exclusive key lock after the
  database lock (the writers' order) and holds it until the journal is written, so a key writer
  that bypassed the database lock with `--force` is refused by the lock, and one that starts
  later by the journal (`acquireRestoreKeyLock`, KEY-EPOCH-TAILS-1 item 2; not taken with
  encryption disabled or `key_dir_lock: database`, where the database lock cannot be bypassed).
  Since both writers also lock before they open the database, the refused writer leaves nothing
  behind and the restore completes. A restore refused before its journal keeps the lock file
  (and so the key directory holding it) and only releases (`restoreKeyLock.Abandon`): unlinking
  a held dek.lock let a writer that had opened it lock the orphan inode while another process
  locked a new file at the path. Guard:
  `TestAdminRestore_ForcedKeyWriterRefusedBeforeJournal` (writer refused, restore completes),
  `TestAdminRestore_Force_RefusedWhileKeyLockHeld`,
  `TestRestoreKeyLock_AbandonKeepsKeyWritersMutuallyExclusive` and
  `TestAdminRestore_RefusedBeforeJournal_LeavesOnlyAnEmptyLockFile` (KEY-RESTORE-TAILS-3 item 1).
  `admin encryption
  migrate-provider-cleanup` is exempt: it shreds only `<dek>.migrate-backup.*`, which the key-file
  registry that `admin backup` archives excludes, so no restore journal names one.
