### Testing
- **Two `keyorix bundle import` tests skip themselves when run as root.** `TestBundleImport_AfterCommitFailureSaysRerun` and `TestBundleImport_ExternalRecordFailureOnUpgradeRecovers` rely on read-only (chmod 0500/0400) fixtures that root ignores, so they failed on every root-run host. No production code changed.
