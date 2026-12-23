### Documentation
- **`insecure_audit_skip_reads` no longer claims a compliance profile refuses it.** No compliance
  profile setting exists today (`complianceProfileGates` in `internal/config` is empty), so the
  sentence in `docs/CONFIGURATION.md` and `docs/UPGRADING.md` described a switch an operator
  cannot turn on. No behaviour changes.

### Testing
- No code or test changes: documentation only.
