### Internal

- Config-space fuzz runner: `RunProc` no longer reports a stop timeout for a server that exited cleanly while a child it left behind still held the output pipe (this failed the scheduled main CI on 2026-12-21 in `TestRunProcStartProbeAndGracefulStop`). The exit status is now the real one, and the left-over process group is killed. A server that ignores SIGTERM is still reported as timed out, and its whole process group is now killed. Test tooling only; no product change.
