### Testing
- **Login timing: structural pin of the failed-login storage operations.** `internal/timingcheck` records, per class (existing user / missing user), the SQL operations of a failed password login, and `docs/fuzzing/login-timing-analysis.md` explains the measured ~400 µs difference. No behaviour change.
