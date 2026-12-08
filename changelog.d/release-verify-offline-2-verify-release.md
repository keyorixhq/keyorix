### Added

- `keyorix verify-release <dir>` checks a downloaded release directory against its `checksums.txt` offline (SHA-256, constant-time compare). It fails, with exit 1 and no partial pass, on a changed, missing or unlisted file, a repeated, absolute or path-traversing name, or a symlink. It does not verify the signature of `checksums.txt`: every successful run says so, and `--trusted-root` is refused instead of ignored. See "Verify a release offline" in `docs/operator/verifying-releases.md`.
