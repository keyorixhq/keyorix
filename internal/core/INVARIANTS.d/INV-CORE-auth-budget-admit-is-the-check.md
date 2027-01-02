- **INV-CORE-auth-budget-admit-is-the-check** A per-address budget (`login`, `password_reset`,
  `sso_begin`) is spent through `budgetAdmit` (`AdmitLoginAttempt`,
  `AdmitPasswordResetAttempt`, `AdmitSSOBeginAttempt`): reserve one attempt first, count every
  other attempt of the key in the window (the own stored row, or the own fallback entry and its
  mirror, excluded), and when those reach the limit release the own reservation and refuse. The
  request whose insert committed last sees every other admitted row, so at most the limit is
  admitted however many arrive at once; a refused request leaves nothing counted. Storage errors
  fall back as `budgetReserve` and `budgetLimited` do (never open), except that the fallback
  reservation is taken with `reserveBelow` (storage writes failing), which records nothing once the
  key is at its fallback limit; and while the budget is degraded a stored row is mirrored before the
  count (`mirrorBelow`, refused only when the key's 4x-limit window is already full, which the stored
  count would refuse as well). The fallback limit applies to a stored row only when its count fails:
  `othersAtLimit` then counts mirrors too and refuses at the fallback limit; the refused request's
  mirror goes only with the refund of its stored row (`budgetReleaseStored`), so a refund that
  fails leaves the row and its mirror both counted (#6467). A count that works keeps the normal limit even while the
  budget is degraded (#6331: one storage error on any key used to hold every address to the
  fallback limit for the window). `reserveBelow` and `mirrorBelow` both refuse at a full 4x-limit
  window, so no add evicts an admitted attempt, even when pending mirrors have filled the window.
  The key is
  `budgetKey`: the IPv4 address, an IPv4-mapped address as its IPv4 address, an IPv6 address as
  its /64; the fallback audit event still names the full client address. Why:
  AUTH-BUDGET-EXACT-1 (report F1, count-then-insert; F3, per-address IPv6 keying). Guard:
  `TestBudgetAdmit_ConcurrentBurstAdmitsAtMostTheLimit`,
  `TestBudgetAdmit_SequentialAdmitsExactlyTheLimit`,
  `TestBudgetAdmit_StorageDownStillAdmitsAtMostTheLimit`,
  `TestBudgetAdmit_StorageDownBurstKeepsAdmittedAttemptsCounted`,
  `TestBudgetAdmit_CountDownBurstKeepsAdmittedAttemptsCounted`,
  `TestBudgetAdmit_DegradedWithHealthyStorageKeepsTheNormalLimit`,
  `TestBudgetAdmit_CountFailedKeepsTheFallbackLimit`,
  `TestBudgetAdmit_CountFailedRefusalWithFailedReleaseLeavesBothCounted`,
  `TestBudgetAdmit_PendingMirrorsCannotLetAWriteFailureEvictAnAdmittedAttempt`,
  `TestAuthBudgets_IPv6CountsBySlash64`,
  `TestAuthBudgets_FallbackAuditKeepsFullAddress` (SQLite and PostgreSQL). Not covered:
  `RecordLoginAttemptRelay` (no production caller) still keys an IPv6 address by the full
  address and refuses the `/64` form; when the count fails while writes land, the one request
  whose write lands before the budget is marked degraded is not mirrored, so one attempt
  above the fallback limit is admitted before the refusals start.
