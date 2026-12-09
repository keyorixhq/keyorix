### Fixed
- **`recover-admin` and `reset-mfa` accept the recovery key as the sheet shows it.** The key
  ceremony prints the key on two lines (on the screen and on the recovery sheet), but
  `--recovery-key -` read one line, so the key typed or pasted as shown was refused as "does not
  match" and audited as a failed recovery attempt. The read now goes on, line by line, until it
  has all 52 symbols or the input ends, ignoring dashes, spaces, line breaks and case as the
  verifier does. A short or wrong key fails as before, with the same error and one audited
  attempt. On a terminal the key is read inside the process with echo off (a prompt says how
  many symbols are still owed), so the second line never reaches the shell. Empty input now
  says `no recovery key read from stdin` and is not counted as an attempt. The key stays a
  wiped byte buffer on every path. Neither the key format nor the verifier changes.

### Documentation
- **Lockout runbook no longer puts the key on a command line.** `docs/operator/j5-lost-admin.md`
  showed `printf '<key>' | keyorix-server admin recover-admin ...`, which leaves the key in shell
  history; it now runs the command and has the operator type or paste the key at the hidden
  prompt (or pipe an `age -d` decryption).

### Testing
- `TestRecoverAdmin_KeyAsDisplayed_SQLite` / `_Postgres` (`server/admin`) feed `recover-admin`,
  through the real dispatcher on a real store, the key lines of the sheet the real ceremony wrote,
  plus one-line, CRLF/trailing-space, re-wrapped, lower-case, missing-line, pre-rotation-key,
  empty and blank-only inputs, and assert the exit code, the audit rows (one failed attempt per
  refused key, none for no key) and that no key group reaches stdout, stderr or an audit row.
  `TestReadRecoveryKeyFromStdin_Terminal` covers the hidden terminal read.
