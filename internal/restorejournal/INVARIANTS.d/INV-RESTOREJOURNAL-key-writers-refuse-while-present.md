- **INV-RESTOREJOURNAL-key-writers-refuse-while-present** Every admin command that writes a key
  file or promotes `dek.key.pending` refuses with `RefuseIfPresent`'s operator message (naming
  `admin restore --recover`) while an interrupted-restore journal exists, under its exclusive
  key lock and before any DEK-rotation crash recovery: `openKeyWriter` and
  `initLocalKeyOpService` (`internal/encryptionops/dek.go`), and since #5306 `openAuthKeyWriter`
  (`encryption auth-encryption rotate` and `migrate`). Why: a restore stages the archive's
  `dek.key.pending`; the crash recovery would promote it into the DEK and the command would then
  write under keys `--recover` is about to replace or undo. Guard:
  `internal/encryptionops/auth_key_writer_restore_journal_test.go` (rotate and migrate, with the
  key files present and with only `dek.key.pending`), `server/admin/restore_keyset_journal_interaction_test.go`.
