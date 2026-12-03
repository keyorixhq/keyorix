- **INV-TLSRELOAD-validate-hook** A pair refused by `Options.Validate` is treated like a
  pair that does not load: `NewWithOptions` fails with the hook's reason (the server does
  not start), and on reload the previous pair keeps being served and the refused one is
  never handed to a handshake, also under concurrent handshakes. The same refused content
  is validated again on every check (a refusal can depend on the clock) but reported
  through `OnReject` once. `OnAccept`/`OnReject` run after the lock is released, so a slow
  or re-entrant callback (an audit write) cannot stall or deadlock the listener.
  Guard: `internal/tlsreload` `TestNewWithOptions_ValidateRefusesAtStart`,
  `TestReloaderValidate_RefusedRotationKeepsPrevious`,
  `TestReloaderValidate_RefusedContentIsRecheckedEveryInterval`,
  `TestReloaderValidate_CallbacksRunWithoutTheLock`,
  `TestReloaderValidate_ConcurrentHandshakesNeverSeeRefusedPair` (-race)
  (`tlsreload_validate_test.go`).
  **Not covered**: what the hook checks; that is the caller's rule (for byo,
  `internal/servercert`).
