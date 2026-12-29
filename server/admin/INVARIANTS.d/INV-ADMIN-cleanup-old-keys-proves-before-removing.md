- **INV-ADMIN-cleanup-old-keys-proves-before-removing** `admin encryption cleanup-old-keys` shreds only
  the copies of a key file beside the live one that a command leaves (`<dek>.migrate-backup.*`,
  `<dek>.backup.*`, `<dek>.unbound-pending-*`, `<file>.pre-restore-*`, `encryption.FindLeftoverKeyCopies`),
  never a live key file, a `*.pending` staging file, an archive or a previous database, and only with
  `--confirm`, under the exclusive database lock and `dek.lock`, and while all of these hold: no rotation
  staging file and no interrupted-restore journal exists; the current key set opens with the current
  passphrase (`Service.Initialize`); and the database's `kek.epoch` is this key set's
  (`encryption.KEKChangeSettled`: a rotate-kek whose last database step was lost is refused, as nothing
  records a server start). On PostgreSQL `--force` past the database lock is refused as for a KEK change
  (`refuseForcedKEKChange`). A wrapped-DEK copy of any class is shredded only once it is shown to yield
  the current DEK: it opens under the current KEK (`Service.OpenLeftoverWithCurrentKEK`), or with the
  current or the given old passphrase and a salt on this host (`Service.OpenLeftoverWithPassphrase`);
  otherwise it is kept (it may hold another DEK something is still under: a legacy backup's
  pre-rotation DEK, the DEK of a database a restore moved aside, a moved-aside pending DEK). A salt or
  provider file copy is kept while any wrapped-DEK copy is kept. A symlink is never listed, read through
  or removed. Without `--confirm` it removes nothing. Every run that reaches the database lock is an audit event (`admin.encryption.cleanup_old_keys`,
  `_preview`, `_refused`), paths only, no key material; a refusal before the lock says on stderr that it
  was not recorded. Why: FABLE-INFOSEC-REDTEAM-1 C-3 (the old passphrase still opened the current DEK
  through these copies after rotate-kek). Guard: `server/admin/encryption_cleanup_old_keys_test.go`
  (`TestCleanupOldKeys_DryRunListsAndRemovesNothing`,
  `TestCleanupOldKeys_ConfirmRemovesThemAndTheOldPassphraseOpensNothing`,
  `TestCleanupOldKeys_MovedAsidePendingDEKKeptUnlessShownCurrent`, `TestCleanupOldKeys_Refusals`),
  `server/admin/encryption_cleanup_old_keys_safety_test.go` (`TestCleanupOldKeys_Safety_*`: each class
  kept or shredded on disk, dry run and `--confirm`, symlinks, audit outage, second run),
  `server/admin/encryption_cleanup_old_keys_postgres_test.go` (pg-gated).
<!-- section: Backup and restore -->
