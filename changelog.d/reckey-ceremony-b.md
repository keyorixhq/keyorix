### Documentation
- **ADR-108 Amendment 1 (the recovery key ceremony) is Accepted** (Andrei, 2026-12-09 09:11): a plaintext recovery file only when the operator asks for one, and `rotate` without a terminal will refuse unless `--recovery-key-file` or `--recipient` is given.

### Testing
- `TestRecoveryKeyStorageText_DocsEqualCode` (`internal/docsdrift`) fails when the four "Keep it" storage lines of the recovery key differ between the key screen's code and `docs/SELF_HOSTING.md`, `QUICK_START.md`, `docs/operator/j5-lost-admin.md` or ADR-108; `TestRecoveryKeyStorageText_RedOnAnEditedLine` shows it goes red on an edit in each of those places.
