- **INV-KEYFILES-key-writers-commit-by-staged-rename** Every function in internal/crypto,
  internal/keyfiles, internal/encryption, internal/encryptionops and server/admin that creates
  or replaces a file commits it by writing a staging file and renaming (or linking) it over the
  target (`writeKeyFileAtomic`, `durableWriteSync` + `durableRename`, `commitRestoredFile`,
  `os.Rename`), or is listed in `directWriteExemptions` with the reason an in-place write is
  safe there (a write primitive, a lock file, a new O_EXCL file outside any active key set, or
  a file that is not key material, or a helper with no non-test caller, listed in
  `uncalledWriterExemptions` and checked: any non-test reference to it anywhere in the repository
  fails, KEY-LOCK-TAILS-1 item 4). A crash or full disk therefore leaves the old key file or
  the complete new one, never a torn active key. Why: KEY-HYGIENE-1 found the KeyManager
  no-provider salt written in place; KEY-HYGIENE-TAILS-1 item 1 staged it and item 4 added
  this check. Not covered: that the rename targets the file the staging write produced, and
  writes through a form the scan does not recognise (`(*os.File).Write` on a handle opened
  elsewhere, `io.Copy`, a helper in another package). Guard:
  `TestEveryKeyMaterialWriterUpdatesTheManifest` (manifest_writers_structural_test.go,
  atomic-write check), watched red by `TestDirectWriteCheck_ReportsAnInPlaceKeyWrite`;
  `uncalled_writer_exemptions_test.go:TestUncalledWriterExemptions_HaveNoCaller`, watched red by
  `TestHelperReferences_SeesACaller`.
