### Fixed
- **`scripts/demo/trigger-anomaly.sh reset` deletes its throwaway accounts again.** It still passed `--by admin@keyorix.demo` to `keyorix user delete`, which v0.98.0 removed (exit 2), and sent the CLI's answer to `/dev/null`, so every reset reported success-shaped output while leaving the `intern-*` / `anomaly-demo-*` users behind. The script now drops the flag, tells "already gone" (not in `user list`) from "REFUSED" (the delete failed) and prints the CLI's reason.

### Testing
- **`TestDemoScriptsOnlyUseRealCLIFlags` (`scripts/demo`) checks every `keyorix` invocation in `scripts/demo/*.sh` and `scripts/e2e/*.sh` against the real CLI's `--help`.** An unknown subcommand or flag fails it; hidden flags and the removed-flag stubs (`--by`) count as unknown. Its doc comment lists what it cannot see (heredocs, variables in command or flag position, `eval`, multi-line quoted strings, printed messages and exit codes).
- **`TestAnomalyReset_*` (`scripts/demo`) run the real `reset` against a stub `keyorix`** and pin the delete call (no `--by`) and the refused / already-gone messages.
