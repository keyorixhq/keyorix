### Internal
- **Web unit tests no longer fail on a loaded machine.** `web/vitest.config.ts` sets `testTimeout` and `hookTimeout` to 30 s (the 5 s default failed a different handful of files per run under load); a test that really hangs still fails, after 30 s.
