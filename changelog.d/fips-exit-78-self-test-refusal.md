### Changed

- **The FIPS 140-only boot self-test refusal exits 78.** `keyorix-server` under `GODEBUG=fips140=only` now exits 78 (operator action required) with the operator hint line when its boot self-test fails (`Refusing to start: fips140 self-test failed on ...`), like every other refusal only an operator can fix; it exited 1 before, so the shipped systemd unit retried it every 30 s. Breaking for automation that tests for status 1 (accepted before 1.0); see the section "FIPS 140-only boot self-test refusal exits 78" in `docs/UPGRADING.md`.

### Testing

- `TestMain_FIPSSelfTestRefusalExits78` (`server`) reads the refusal out of `main()` and runs it on a stubbed self-test failure in a child process: exit 78, the `Refusing to start: fips140 self-test failed on` line and the exit-78 hint last on stderr. `TestMain_RunsFIPSSelfTestBeforeKeysAreLoaded` now requires `bootFatal(operatorFixWith(...))`, and `internal/refusaldocs` keeps the page's entry for this refusal.
