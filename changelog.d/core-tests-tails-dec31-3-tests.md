### Testing
- **Auth-budget rejection metric test passes under `-count=N`.** `TestAuthBudgetRejectionMetric` reads the process-global counter as a delta, so a repeated run in one process no longer sees the previous run's rejection. New invariant `INV-CORE-audit-deployment-id-read-under-seal-lock` records the lock rule that the two `TestRestartReview_*HoldTheLock` race tests guard.
