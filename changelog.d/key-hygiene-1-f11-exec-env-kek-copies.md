### Security
- **The `exec` key provider no longer quotes the helper's stderr.** When the KEK helper exits
  non-zero the start error now says `command "<argv0>" failed (exit status N)` and that its
  stderr is not shown; before, it carried up to 200 bytes of the helper's stderr, which can echo
  the key or the helper's own credentials, into the start error and the logs. The helper's
  stderr now goes to the null device; run the command by hand to see its message.
- **The `env` and `exec` key providers wipe every copy of an encoded KEK.** The `env` provider's
  byte copy of the variable and the `exec` provider's stdout buffer are zeroed once the KEK is
  decoded or refused, on every path (non-zero exit, output over the cap, no output, decode
  refused); the stdout buffer reads straight from the pipe and wipes its old array when it grows.
  The `env` provider's Go string of the variable cannot be wiped; use `file` or `exec` where
  that matters.

### Testing
- `TestExecErrors_CarryNoHelperOutput` (`internal/crypto`): no exec refusal carries a byte of
  the helper's stdout or stderr (fails before this change: the stderr canary was quoted).
  `TestExecStdoutBuffer_WipedOnEveryPath`, `TestLimitedBuffer_GrowWipesTheOldArray`,
  `TestLimitedBuffer_ReadFromCap` and `TestDecodeOwnedKeyMaterial_WipesTheEncodedCopy` pin the
  wipes. `TestStderrHint` and `TestStderrHint_S23_ExactlyAtLimit` are removed with `stderrHint`.
