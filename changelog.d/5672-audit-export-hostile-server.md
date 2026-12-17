### Testing
- **`keyorix audit export` now has a hostile-server fuzz target.** `FuzzAuditExportHostileServer` drives the paging loop against a loopback server whose page sequence and responses are fuzz input, and judges the effect on stdout and the summary line. Ten open findings are recorded as `Known` entries with reproducer tests; no production code changed.
