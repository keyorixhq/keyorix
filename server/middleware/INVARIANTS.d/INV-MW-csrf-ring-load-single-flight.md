- **INV-MW-csrf-ring-load-single-flight** While the CSRF key ring is not loaded, one load runs at a
  time (`CSRFProtection.joinLoad`) and every request that needs the ring (`Require` on a
  cookie-authenticated change, `IssueCookie` on a response to a request carrying a session cookie)
  waits for that same load, at most until its deadline (`csrfKeyringLoadTimeout`) or its own
  cancellation, and then uses only a ring the load stored: fail closed, never a request accepted
  or a token issued without a loaded ring. A waiter whose own ctx ends is refused promptly, not
  held until the load ends, while the shared load continues for the other waiters and stores its
  ring (no second read of storage). A load that ran into its deadline is not retried for
  `csrfKeyringRetryAfterHang`; requests in between are refused at once. A load that fails fast is
  retried by the next request. Why: SUPERFAN-1231 observation 1 (#6270): `keyring` held its mutex
  across the storage read, so with storage hanging from the first request every request queued for
  its own 10 s load, one after another. Guard: `TestCSRFProtection_HungRingLoadIsSharedNotQueued`,
  `TestCSRFProtection_CancelledWaiterFailsClosedWithoutWaitingForTheLoad`,
  `TestCSRFProtection_CancelledWaiterDoesNotPoisonSharedLoad`,
  `TestCSRFProtection_HungRingLoadBoundedAndRetriedAfterPause`,
  `TestCSRFProtection_LateStartedLoadKeepsTheDeadlineTheWaitersUse` (the read's context ends at the
  deadline the waiters use even when its goroutine starts late, #6466),
  `TestCSRFProtection_LoadsRingLazilyAndFailsClosed`,
  `TestCSRFProtection_StoreIgnoringContextStaysInFlightPastDeadline` (a store that ignores its
  context keeps its load in flight past the deadline; until it returns, requests are refused at
  once and no new load starts; a ring it returns late is stored).
