- **INV-ENCRYPTION-new-passphrase-confirmed-on-terminal** A NEW master passphrase read from an
  interactive terminal (`rotate-kek`, `migrate-provider --to-type password`, via
  `crypto.PassphraseSource.AsNew()`) is asked twice ("New master passphrase: ", "Confirm new master
  passphrase: ") and refused, with a non-zero exit, when the entries differ or either is empty; the
  CURRENT passphrase of those commands is labelled "Current master passphrase: " and asked once.
  Both entries are wiped on every return path. File, fd, env and piped-stdin sources are never
  prompted or confirmed, so scripts keep working. Why: one typo at a single prompt re-wraps the DEK
  under a passphrase nobody knows and locks the installation out
  (KEK-PASSPHRASE-PROMPT-DEC-1). Guard: `internal/crypto/passphrase_confirm_test.go`
  (`TestResolvePassphrase_NewFromTerminal_IsConfirmed`,
  `TestResolvePassphrase_NewFromNonTerminal_NeverPromptsTwice`), through the
  `stdinIsTerminal`/`readTerminalPassword` seams (no pty); and
  `internal/encryptionops/new_passphrase_callsites_guard_test.go`
  (`TestNewPassphraseCallSites_UseAsNewAndAsCurrent`), which checks on the syntax tree of
  `internal/encryptionops` and `server/admin` that every `crypto.ResolvePassphrase` of the
  new-passphrase env var passes `….AsNew()` (at least two: `RotateKEKWithConfig`,
  `TargetPassphrase`) and that `RotateKEKWithConfig`/`MigrateProviderWithConfig` pass the
  current source as `….AsCurrent()`. **Not covered**: a new passphrase resolved through another
  helper or env var name, and the real pty path, which the sandbox cannot open.
<!-- section: Key derivation / domain separation -->
