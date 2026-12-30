### Fixed

- `keyorix machine token issue --help`, the `--expires-in-days` and `--never-expires` flag help and the `--expires-in-days` usage error now say that a token for an agent identity is capped at 90 days and that `--never-expires` is refused for it (HTTP 400). The server rule is unchanged.
- `keyorix legal-hold --help` no longer says a hold blocks the login-attempt prune, which is exempt (rate-limit state). It names what a hold blocks: the audit-log retention purge, the soft-delete retention purge, the data-retention purge and the JIT-expiry sweep. No server change.
- `keyorix doctor --help` no longer lists a minimum-CLI-version check (the server stopped publishing one); `keyorix user force-password-reset --help` says the restricted account can still read its own profile. The generated CLI reference and man page are regenerated.
