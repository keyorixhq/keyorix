- **INV-ADMIN-readers-never-create-key-files** An admin command that only reads the keys never
  creates a key file: before `Service.Initialize` (which generates a missing salt, DEK or KMS-wrapped
  KEK) and before the key lock file, it checks that every file `keyfiles.RequiredKeyFilePaths` names
  exists, and otherwise fails naming each missing path and `admin encryption init`. Covered: `diagnose`,
  `backup` (before the locks, and again under the key lock in `unwrapManifestKeyFingerprint`), every
  `unlockEncryptionService` caller (`audit export-checkpoint-key`, `accept-loss`, `repair-row`, the
  restore notification-URL step), and the `encryptionops.InitLocalKeyOpService(createKeys=false)`
  readers (`encryption status`, `validate`, `rotate --dry-run`, `key-secret export`, the TLS step-up),
  and `encryption auth-encryption status` and `validate` (`encryptionops.requireAuthReaderKeys`).
  Key writers keep the DEK-only check (`openKeyWriter`); server boot generates keys by design. Why:
  keys audit F2 (`admin backup` on an empty data dir generated a salt and a DEK; `encryption status`
  with the salt missing wrote a new salt). Guard:
  `server/admin/readonly_commands_no_keygen_test.go`
  (`TestReadOnlyAdminCommands_EmptyOrPartialKeyDir_RefuseAndCreateNothing`, every command through
  `Execute`, empty dir and DEK-without-salt), `server/admin/diagnose_readonly_test.go`, and
  `TestEveryAdminCommandIsClassifiedForKeyCreation` (`server/admin/readonly_commands_classified_test.go`:
  every runnable admin command is in that list or classified as writer, shared-helper reader or keyless).
