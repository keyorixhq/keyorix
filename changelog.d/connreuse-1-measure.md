### Documentation
- Fuzzing: `docs/fuzzing/connreuse-measurement-2026-12.md` records how connection reuse was measured for the hostile-server harnesses in `fuzz/thirdparty` (pgx, mysql), which targets can reuse a connection, what the oracles would lose, and the verdict. No harness code changed.
