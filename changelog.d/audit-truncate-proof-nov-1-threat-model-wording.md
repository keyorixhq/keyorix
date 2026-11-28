### Documentation
- Audit-chain threat model, security architecture and threat model: corrected the claim that deleting the latest checkpoint row only makes `verify` fail closed "until the next scheduler re-baseline" and lets a truncation be re-blessed. Measured on SQLite and PostgreSQL: a tail cut stays detected when the newest checkpoint, every checkpoint row, the high-water mark or the verification-state row is also deleted, and stays detected after a restart. The one combination not caught on the box (a cut back to before the verification-state marker event with all of those erased) is now stated plainly, with the off-box `--anchor` as its remedy.

### Testing
- New `TestTruncationProof_*` tests (SQLite, and Postgres behind `KEYORIX_TEST_PG_DSN`) and `TestVerifyAudit_Truncation_*` process-level tests pin the verdict and the message class for every tail-truncation case, and for a retention purge with and without extra tail deletion.
