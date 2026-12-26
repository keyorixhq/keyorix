### Fixed

- `keyorix-server admin validate` no longer passes a database the server refuses to start on. When the database can be reached it runs the server's read-only schema epoch and compatibility-floor check (ADR-097, ADR-101), fails with the server's own message, and migrates and writes nothing. A database it cannot reach (no SQLite file yet, in-memory or remote storage, an unreachable PostgreSQL server) is printed as `NOT CHECKED`, never as passed.
- `keyorix verify-release` now says on a checksums-only run that only checksums were verified, and takes `--require-signature`: the command exits non-zero unless the signature of `checksums.txt` was verified (exit 2 without `--trusted-root`, exit 1 for a missing or bad signature).
