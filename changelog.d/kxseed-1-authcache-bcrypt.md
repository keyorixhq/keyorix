### Changed

- Auth-cache differential fuzzer: the target runs with bcrypt's minimum work factor for the duration of the fuzz target and restores the production factor afterwards, so seed replay and live fuzzing spend their time on cache and storage paths instead of password hashing. The oracles compare the auth cache with storage and never read the work factor. Test tooling only; no product change.
