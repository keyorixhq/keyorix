### Added

- `keyorix-server admin audit restart-chain` (offline, exclusive lock, master passphrase, recovery key on stdin, two different typed names, `--expect-first-broken-id`) plans a segment restart of a broken audit chain and prints the closed segment, its breaks, the rollback check and the plan digest. It writes nothing in this release: `--confirm --plan <digest>` refuses a digest the chain no longer matches, and refuses the matching one too, until the server can verify past a restart record (ADR-134 FORMAT-2). Without the SQLite witness file it requires `--no-anchor-dir-acknowledged` (#4824).

### Changed

- `admin audit repair-row` refuses equal names with "two different names (typed, not authenticated: they do not prove that two people took part)" instead of "two different people" (#4824).
