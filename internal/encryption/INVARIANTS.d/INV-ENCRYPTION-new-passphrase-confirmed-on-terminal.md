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
  `stdinIsTerminal`/`readTerminalPassword` seams (no pty). **Not covered**: that every call site
  that reads a new passphrase uses `AsNew()` (two today: `RotateKEKWithConfig`,
  `TargetPassphrase`), and the real pty path, which the sandbox cannot open.
<!-- section: Key derivation / domain separation -->
