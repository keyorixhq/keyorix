### Testing
- **The backup round-trip fuzzer now restores an older archive over a newer host.** `FuzzBackupRestoreRoundTrip` requires the rollback refusal both with the host's database in place and with only the witness file left, so a backup that records no audit high-water mark no longer passes. New oracle-health plant `admin-backup-highwater-dropped`. Test infrastructure only.
