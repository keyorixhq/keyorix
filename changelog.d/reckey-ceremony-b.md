### Documentation
- **ADR-108 Amendment 1 (the recovery key ceremony) is Accepted** (Andrei, 2026-12-09 09:11): a plaintext recovery file only when the operator asks for one, and `rotate` without a terminal will refuse unless `--recovery-key-file` or `--recipient` is given.

- The ADR now lists which amendment tasks are on main (T1-T3 and T9) and which are not (T4 no-terminal rule, T5 container rule, T6, T7, T8, T10), and marks "the key is never printed" as not yet enforced: today `rotate` without a terminal still prints the key. Code references in the ADR use function names instead of line numbers.

### Testing
- `TestRecoveryKeyStorageText_DocsEqualCode` (`internal/docsdrift`) fails when the four "Keep it" storage lines of the recovery key differ between the key screen's code and `docs/SELF_HOSTING.md`, `QUICK_START.md`, `docs/operator/j5-lost-admin.md` or ADR-108; `TestRecoveryKeyStorageText_RedOnAnEditedLine` shows it goes red on an edit in each of those places.
- ADR conformance ledger row `ADR-108-A1-VERIFIER-STORED-ONLY-AFTER-TYPED-CHECK`, proved by `TestRotateCeremony_AbortBeforeCheck_StoresNothing`.
