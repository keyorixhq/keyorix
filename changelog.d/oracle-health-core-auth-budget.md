### Testing

- Oracle-health suite: 12 planted-defect entries for the per-IP auth budgets (limits, IP canonicalisation, relay validation, prune clamp) and the in-memory fallback limiter (index leaks, key cap). FuzzAuthBudgetLedger: the relay op can now reach the future-timestamp case, plus seeds for the password-reset and SSO limits. FuzzAuthFallbackLimiterBounded: stale byStored check and seeds for every way an attempt leaves.
